//! Store-owned typed publication. Hosts receive bytes only after
//! the attempt is durable. Owned entity sections extend the same typed worker.
use super::*;
use phi_core::{
    ids::BatchId,
    projection::Kind,
    sync::prepared::{Artifact, Context, Snapshot},
    wire::commits,
};
#[path = "data_sync_local_state.rs"]
pub(crate) mod local_state;
#[path = "data_sync_publish_owner.rs"]
mod owner;
#[path = "data_sync_publish_sections.rs"]
mod sections;

#[derive(Default)]
pub(super) struct RoundState {
    pending: Option<(BatchId, i64)>,
    settings_done: bool,
    rule_published: usize,
    pin_published: usize,
    rule_live_phase: bool,
    pin_live_phase: bool,
    bookmark_published: usize,
    bookmark_deletion_slice: Option<BTreeSet<Vec<u8>>>,
    bookmark_deletion_selected: bool,
    bookmark_attempted: BTreeSet<Vec<u8>>,
    pub(super) bookmark_deferred: BTreeSet<Vec<u8>>,
    /// The publication held back a new bookmark of this device that was
    /// otherwise ready, only because the round's pull brought bookmarks of
    /// its Space (`bookmark_deferred`). The end of a drained round tells the
    /// driver, which asks for one more round (finding 4 of the replica
    /// witnesses, fixed 2026-11-23).
    pub(super) bookmark_deferred_ready: bool,
    bookmark_oversized_rows: BTreeSet<String>,
    conflicts: u8,
    section_done: [bool; 5],
    section_conflicts: [u8; 5],
    space_initial_after: Option<String>,
    space_initial_done: bool,
    section_after: [Option<Vec<u8>>; 5],
    section_block: [Option<Block>; 5],
    section_retry: [Option<BTreeSet<Vec<u8>>>; 5],
}
impl RoundState {
    pub(super) fn in_flight(&self) -> bool {
        self.pending.is_some()
    }
}

#[derive(Debug)]
pub struct Prepared {
    handle: Handle,
    batch: BatchId,
}
#[cfg(test)]
impl Prepared {
    pub(in crate::data) fn a23_probe(mount: MountToken) -> Self {
        Self {
            handle: Handle::a23_probe(mount),
            batch: BatchId::from_bytes([0xA2; 16]),
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Block {
    MappingPaused,
    HeldArrival,
    BaselineUnavailable,
    RepairRequired,
    Oversized,
    ClockExhausted,
    MetadataPending,
    Dependency,
    /// The Pin section waits only because the Pin context that the round
    /// captured is not the current one, or is withheld (a pending scope
    /// choice, its setting not yet accepted, a held settings arrival, a
    /// pending remote page): a round of this context has nothing of Pins to
    /// send, and a later round sends them (2026-11-30). A driver counts such
    /// a round as neither finished nor failed.
    PinScope,
    /// A never-published item lacks the local state that its publication
    /// reads and that no round can supply (M6-4a): the Store skips or blocks
    /// it. A driver reports the round as failed for that reason, never as a
    /// success (`data_sync_local_state.rs`).
    LocalStateMissing,
    /// An uncertain request belongs to retired transport/security context.
    /// A later versioned pull or explicit lifecycle recovery must settle it.
    RetiredContext,
}
#[derive(Debug)]
pub enum Preparation {
    NoChange,
    Ready(Prepared),
    Blocked(Block),
    ObserveProfiles(metadata::initial_profiles::Attempt),
    RenameProfile(metadata::names::Effect),
    CheckProfileName(metadata::names::reclaim::Check),
}
#[derive(Debug)]
pub struct Attempt {
    handle: Handle,
    batch: BatchId,
    number: i64,
    body: Vec<u8>,
    device: String,
}
impl Attempt {
    pub fn body(&self) -> &[u8] {
        &self.body
    }
    pub fn device_id(&self) -> &str {
        &self.device
    }
    pub fn path(&self) -> &'static str {
        updates::COMMAND_PATH
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    Accepted,
    PullRequired,
    RetryLater,
    Blocked(Block),
}

pub(super) fn gate(db: &Connection, active: &Active) -> Result<(), Error> {
    if active
        .round
        .as_ref()
        .is_none_or(|r| r.phase() != round::Phase::PublicationAllowed)
        || active.publication.in_flight()
        || !active.state.full_replay_complete
    {
        return Err(Error::SyncRound(round::Error::WrongPhase));
    }
    let current: BTreeSet<String> = db
        .prepare("SELECT local_id FROM profiles WHERE availability=0 AND scope=0")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    if current!=active.inventory || db.query_row("SELECT EXISTS(SELECT 1 FROM profiles p WHERE availability=0 AND scope=0 AND NOT EXISTS(SELECT 1 FROM profile_mappings m WHERE m.local_id=p.local_id))",[],|r|r.get::<_,bool>(0))? {
        return Err(Error::SyncGate(round::Gate::MappingPaused));
    }
    Ok(())
}
fn held(db: &Connection) -> Result<bool, Error> {
    let tag = phi_core::merge::client_tag_hash("phi-settings");
    db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=? AND disposition=0) OR EXISTS(SELECT 1 FROM unmatched_tombstones WHERE tag_hash=?)",params![tag,tag],|r|r.get(0)).map_err(Into::into)
}
fn missing_baseline(db: &Connection) -> Result<bool, Error> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=1 AND server_payload IS NULL)",
        [],
        |r| r.get(0),
    )
    .map_err(Into::into)
}
fn unknown_association(db: &Connection) -> Result<bool, Error> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=1 AND server_id IS NOT NULL AND server_payload IS NULL)",[],|r|r.get(0)).map_err(Into::into)
}
pub(super) fn arm_replay(db: &Connection, settings_cursor_loss: bool) -> Result<(), Error> {
    let state = read_state(db)?.ok_or(Error::InvalidData)?;
    let generation = state
        .replay_generation
        .checked_add(1)
        .ok_or(Error::Exhausted)?;
    db.execute("UPDATE sync_state SET marker=NULL,replay_in_progress=1,full_replay_complete=0,replay_generation=?,cursor_loss=? WHERE singleton=1",params![generation,settings_cursor_loss])?;
    db.execute(
        "UPDATE kind_sync_state SET replay_required=1,replayed_for_empty=0,cursor_loss=(kind=1 AND ?)",
        [settings_cursor_loss],
    )?;
    Ok(())
}
pub(super) fn replay_drained(db: &Connection) -> Result<(), Error> {
    // A complete replay with no live, unreadable or tombstone settings record
    // proves absence. A delta with no changes cannot establish that proof.
    if missing_baseline(db)? && !held(db)? {
        db.execute("UPDATE entity_cursors SET server_id=NULL,server_version=0,server_provenance=NULL WHERE kind=1 AND server_payload IS NULL",[])?;
    }
    Ok(())
}
fn same(a: &Snapshot, b: &Snapshot) -> bool {
    a.key == b.key
        && a.local_claim == b.local_claim
        && a.projection == b.projection
        && a.base_server_id == b.base_server_id
        && a.base_server_version == b.base_server_version
        && a.scope_generation == b.scope_generation
        && a.deleted == b.deleted
        && (!(a.deleted && a.key.kind == Kind::Bookmark) || a.local_revision == b.local_revision)
        && a.dependencies == b.dependencies
}
fn candidates(db: &Connection) -> Result<Vec<journal::Journal>, Error> {
    let mut q=db.prepare("SELECT b.batch_uuid FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE c.kind=1 AND c.identity=CAST('phi-settings' AS BLOB) AND b.status IN (0,1,2,3) ORDER BY b.batch_uuid")?;
    let mut rows = q.query([])?;
    let mut journals = Vec::new();
    while let Some(row) = rows.next()? {
        if journals.len() == 200_000 {
            return Err(Error::InvalidData);
        }
        let batch = BatchId::from_bytes(
            row.get::<_, Vec<u8>>(0)?
                .try_into()
                .map_err(|_| Error::InvalidData)?,
        );
        let j = journal::read(db, batch)?.ok_or(Error::InvalidData)?;
        if j.artifact.record().entries.len() != 1 {
            return Err(Error::UnsupportedState);
        }
        journals.push(j);
    }
    Ok(journals)
}
fn context(active: &Active, j: &journal::Journal) -> Result<(), Error> {
    let context = j.artifact.record().context;
    if context.store != active.handle.mount.store
        || context.security_generation != active.handle.mount.security
        || context.enrollment_epoch != active.state.enrollment_epoch
        || Some(j.artifact.request().birthday()) != active.state.birthday.as_deref()
        || j.artifact.request().cache_guid() != active.device
    {
        return Err(Error::StaleSession);
    }
    Ok(())
}

impl Store<'_, '_> {
    /// Plan only the settings section from current Core registers. `operation`
    /// allocates a journal only if there is no compatible retained attempt.
    pub fn prepare_sync_settings(
        &mut self,
        token: MountToken,
        handle: &Handle,
        operation: OperationId,
        private: &DevicePrivateKey,
    ) -> Result<Preparation, Error> {
        self.a23_dispatch_guard()?;
        if token != handle.mount {
            return Err(Error::StaleSession);
        }
        let mut active = self.take_sync(handle)?;
        gate(&self.db, &active)?;
        if active.recovery_only && !self.db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches b JOIN prepared_commits c ON b.batch_uuid=c.batch_uuid WHERE b.status=1 AND c.kind=1)",[],|r|r.get::<_,bool>(0))? {
            self.sync_session.active = Some(active);
            return Ok(Preparation::NoChange);
        }
        if active.publication.settings_done {
            self.sync_session.active = Some(active);
            return Ok(Preparation::NoChange);
        }
        let mut retained = candidates(&self.db)?;
        let recovering = retained
            .iter()
            .any(|j| j.status == journal::Status::OutcomeUnknown);
        if !recovering && held(&self.db)? {
            self.sync_session.active = Some(active);
            return Ok(Preparation::Blocked(Block::HeldArrival));
        }
        if !recovering && unknown_association(&self.db)? {
            self.sync_session.active = Some(active);
            return Ok(Preparation::Blocked(Block::BaselineUnavailable));
        }
        if !recovering && settings::sync::coupled_scope_pending(&self.db)? {
            self.sync_session.active = Some(active);
            return Ok(Preparation::Blocked(Block::MetadataPending));
        }
        if !recovering && settings::sync::healed_without_intent(&self.db)? {
            active.publication.settings_done = true;
            self.sync_session.active = Some(active);
            return Ok(Preparation::NoChange);
        }
        let snapshot = settings::sync::publication(&self.db)?;
        let unknown: Vec<_> = retained
            .iter()
            .enumerate()
            .filter(|(_, j)| j.status == journal::Status::OutcomeUnknown)
            .map(|(i, _)| i)
            .collect();
        if unknown.len() > 1 {
            return Err(Error::RecoveryRequired);
        }
        let selected = unknown.first().copied().or_else(|| {
            snapshot.as_ref().and_then(|snapshot| {
                retained.iter().position(|j| {
                    same(&j.artifact.record().entries[0].snapshot, snapshot)
                        && (j.status == journal::Status::Oversized || context(&active, j).is_ok())
                        && (j.status != journal::Status::Processed || !j.entries.contains(&1))
                })
            })
        });
        let j = if let Some(i) = selected {
            let j = retained.swap_remove(i);
            if j.status == journal::Status::Oversized {
                self.sync_session.active = Some(active);
                return Ok(Preparation::Blocked(Block::Oversized));
            }
            if context(&active, &j).is_err() {
                self.sync_session.active = Some(active);
                return Ok(Preparation::Blocked(Block::RetiredContext));
            }
            j
        } else {
            let Some(snapshot) = snapshot else {
                // A drained, readable remote projection now equals current
                // intent. There is no uncertain attempt selected above and no
                // remaining repair to block or report, even without our ACK.
                if self.db.query_row("SELECT EXISTS(SELECT 1 FROM live_rejections WHERE kind=1 AND identity=CAST('phi-settings' AS BLOB))", [], |r|r.get::<_,bool>(0))? {
                    // A settled rejection.
                    self.commit_lifecycle_as(
                        read::Families::NONE,
                        |db| {
                        db.execute("DELETE FROM live_rejections WHERE kind=1 AND identity=CAST('phi-settings' AS BLOB)", [])?;
                        Ok(())
                    },
                        |_| Ok(()),
                    )?;
                }
                active.publication.settings_done = true;
                self.sync_session.active = Some(active);
                return Ok(Preparation::NoChange);
            };
            if enrollment::contains(&self.db,operation)? || read_receipt(&self.db,operation)?.is_some()
                || self.db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=? OR request_uuid=?) OR EXISTS(SELECT 1 FROM host_effects WHERE operation_uuid=?)",params![operation.as_bytes().as_slice(),operation.as_bytes().as_slice(),operation.as_bytes().as_slice()],|r|r.get::<_,bool>(0))?
            {return Err(Error::OperationIdConflict);}
            let key = self.preview_domain_payload(&active.permit, private)?;
            let artifact = Artifact::prepare(
                Context {
                    store: token.store,
                    batch: BatchId::from_bytes(*operation.as_bytes()),
                    request: operation,
                    parent: None,
                    security_generation: token.security,
                    enrollment_epoch: active.state.enrollment_epoch,
                },
                vec![snapshot],
                active.state.birthday.as_deref().ok_or(Error::InvalidData)?,
                &active.device,
                key.key(),
            )
            .map_err(|_| Error::InvalidData)?;
            journal::Journal::new(artifact)
        };
        let batch = j.artifact.record().context.batch;
        let exists = journal::read(&self.db, batch)?.is_some();
        let mut allowed = false;
        #[cfg(test)]
        let failure = self.failure;
        // Journals and rejections of the settings commit.
        self.commit_lifecycle_as(
            read::Families::NONE,
            |db| {
                allowed = rejections::after_pull(db, &j.artifact.record().entries[0])?;
                if !allowed {
                    return Ok(());
                }
                // Fence complete unsent reservations while retaining exact evidence.
                for obsolete in &retained {
                    if obsolete.status == journal::Status::Prepared
                        && obsolete.artifact.record().context.batch != batch
                    {
                        let id = obsolete.artifact.record().context.batch;
                        journal::withdraw_unsent(db, id, |_| Ok(()))?;
                    }
                }
                if !exists {
                    journal::insert(db, &j, |_i| {
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::SyncPrepared(_i))?;
                        Ok(())
                    })?;
                }
                rejections::validate(db)?;
                Ok(())
            },
            |_| Ok(()),
        )?;
        self.sync_session.active = Some(active);
        Ok(if allowed {
            Preparation::Ready(Prepared {
                handle: handle.clone(),
                batch,
            })
        } else {
            Preparation::Blocked(Block::RepairRequired)
        })
    }

    /// Call at serialized native dispatch admission, not when queueing a send.
    /// The returned bytes were frozen before this durable attempt increment.
    pub fn issue_sync_commit(
        &mut self,
        token: MountToken,
        prepared: Prepared,
        private: &DevicePrivateKey,
    ) -> Result<Attempt, Error> {
        self.a23_dispatch_guard()?;
        self.round_step(|store| store.issue_sync_commit_step(token, prepared, private))
    }
    fn issue_sync_commit_step(
        &mut self,
        token: MountToken,
        prepared: Prepared,
        private: &DevicePrivateKey,
    ) -> Result<Attempt, Error> {
        self.a23_dispatch_guard()?;
        if token != prepared.handle.mount {
            return Err(Error::StaleSession);
        }
        let mut active = self.take_sync(&prepared.handle)?;
        gate(&self.db, &active)?;
        let mut j = journal::read(&self.db, prepared.batch)?.ok_or(Error::StaleSession)?;
        if active.recovery_only && j.status != journal::Status::OutcomeUnknown {
            return Err(Error::SyncGate(round::Gate::MappingPaused));
        }
        if !rebatch::ordered(&self.db, &j)? {
            return Err(Error::RecoveryRequired);
        }
        context(&active, &j)?;
        let kind = sections::family(&j)?;
        if kind == Kind::Settings {
            if active.publication.settings_done
                || (j.status != journal::Status::OutcomeUnknown
                    && (held(&self.db)?
                        || settings::sync::coupled_scope_pending(&self.db)?
                        || unknown_association(&self.db)?
                        || settings::sync::healed_without_intent(&self.db)?))
            {
                return Err(Error::RecoveryRequired);
            }
            if j.artifact.record().entries.len() != 1 {
                return Err(Error::UnsupportedState);
            }
            if j.status != journal::Status::OutcomeUnknown
                && settings::sync::publication(&self.db)?
                    .as_ref()
                    .is_none_or(|s| !same(s, &j.artifact.record().entries[0].snapshot))
            {
                return Err(Error::StaleSession);
            }
        } else {
            sections::dispatchable(&self.db, &active, &j)?;
        }
        let key = self.preview_domain_payload(&active.permit, private)?;
        j.artifact
            .verify_key(key.key())
            .map_err(|_| Error::RecoveryRequired)?;
        drop(key);
        let previous = j.status;
        let attempt = j.attempt;
        j.begin_attempt()?;
        #[cfg(test)]
        let failure = self.failure;
        // The journal of the attempt.
        self.commit_lifecycle_as(
            read::Families::NONE,
            |db| {
                for entry in &j.artifact.record().entries {
                    if !rejections::after_pull(db, entry)? {
                        return Err(Error::RecoveryRequired);
                    }
                }
                journal::save(db, &j, previous, attempt, |_i| {
                    #[cfg(test)]
                    tests::fail(failure, tests::Failure::SyncCommit(_i))?;
                    Ok(())
                })
            },
            |_| Ok(()),
        )?;
        if kind == Kind::Rule {
            active.publication.rule_published = active
                .publication
                .rule_published
                .checked_add(j.artifact.record().entries.len())
                .ok_or(Error::Exhausted)?;
        }
        if kind == Kind::Pin {
            active.publication.pin_published = active
                .publication
                .pin_published
                .checked_add(j.artifact.record().entries.len())
                .ok_or(Error::Exhausted)?;
        }
        if kind == Kind::Bookmark {
            active.publication.bookmark_published = active
                .publication
                .bookmark_published
                .checked_add(j.artifact.record().entries.len())
                .ok_or(Error::Exhausted)?;
            active.publication.bookmark_attempted.extend(
                j.artifact
                    .record()
                    .entries
                    .iter()
                    .map(|e| e.snapshot.key.identity.clone()),
            );
        }
        active.publication.pending = Some((prepared.batch, j.attempt));
        let result = Attempt {
            handle: prepared.handle,
            batch: prepared.batch,
            number: j.attempt,
            body: j.artifact.request().body().to_vec(),
            device: active.device.clone(),
        };
        self.sync_session.active = Some(active);
        debug_assert!(
            self.db.is_autocommit(),
            "A23: transaction held at commit dispatch"
        );
        Ok(result)
    }
    pub fn fail_sync_commit(&mut self, attempt: Attempt) -> Result<(), Error> {
        self.round_step(|store| store.fail_sync_commit_step(attempt))
    }
    fn fail_sync_commit_step(&mut self, attempt: Attempt) -> Result<(), Error> {
        let active = self.take_sync(&attempt.handle)?;
        if active.publication.pending != Some((attempt.batch, attempt.number)) {
            return Err(Error::StaleSession);
        }
        // Dispatch already persisted uncertainty. No callback is proof of rollback.
        Ok(())
    }
    pub fn finish_sync_commit(
        &mut self,
        attempt: Attempt,
        response: HttpResponse<'_>,
    ) -> Result<Progress, Error> {
        self.round_step(|store| store.finish_sync_commit_step(attempt, response))
    }
    fn finish_sync_commit_step(
        &mut self,
        attempt: Attempt,
        response: HttpResponse<'_>,
    ) -> Result<Progress, Error> {
        let mut active = self.take_sync(&attempt.handle)?;
        if active.publication.pending != Some((attempt.batch, attempt.number)) {
            return Err(Error::StaleSession);
        }
        let mut j = journal::read(&self.db, attempt.batch)?.ok_or(Error::StaleSession)?;
        context(&active, &j)?;
        if j.status != journal::Status::OutcomeUnknown || j.attempt != attempt.number {
            return Err(Error::StaleSession);
        }
        let headers = self.receive_sync_http(&response)?;
        if response.body.len() > wire::MAX_MESSAGE_BYTES {
            return Err(Error::InvalidData);
        }
        let decoded = if response.status == 200 {
            j.artifact.request().decode_response(response.body)
        } else {
            Err(commits::Error::MalformedResponse)
        };
        if decoded == Err(commits::Error::ReconfigurationRequired) {
            self.sync_session.pending_reset = true;
        }
        self.observe_sync_date(
            &response,
            headers,
            decoded.is_ok()
                || matches!(
                    &decoded,
                    Err(commits::Error::ReconfigurationRequired | commits::Error::Server(_))
                ),
        )?;
        if decoded == Err(commits::Error::ReconfigurationRequired) {
            self.persist_sync_reconfiguration(attempt.handle.mount)?;
            return Err(Error::SyncGate(round::Gate::ReconfigurationRequired));
        }
        let Ok(outcomes) = decoded else {
            if rebatch::eligible(&j, response.status, response.body) {
                #[cfg(test)]
                let failure = self.failure;
                // The journal of a smaller batch.
                self.commit_lifecycle_as(
                    read::Families::NONE,
                    |db| {
                        rebatch::apply(db, j, response.body, |_i| {
                            #[cfg(test)]
                            tests::fail(failure, tests::Failure::SyncRebatch(_i))?;
                            Ok(())
                        })
                    },
                    |_| Ok(()),
                )?;
                return Ok(Progress::RetryLater);
            }
            j.response = Some(response.body.to_vec());
            if response.status == 413 {
                j.status = journal::Status::Oversized;
            }
            // The journal of an answer that was no outcome.
            self.commit_lifecycle_as(
                read::Families::NONE,
                |db| {
                    journal::save(
                        db,
                        &j,
                        journal::Status::OutcomeUnknown,
                        attempt.number,
                        |_| Ok(()),
                    )
                },
                |_| Ok(()),
            )?;
            return Ok(if response.status == 413 {
                Progress::Blocked(Block::Oversized)
            } else {
                Progress::RetryLater
            });
        };
        let kind = sections::family(&j)?;
        if kind == Kind::Settings && outcomes.len() != 1 {
            return Err(Error::UnsupportedState);
        }
        j.process(response.body.to_vec())?;
        let revision = header(&self.db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
        let mut blocked = false;
        let mut replay = false;
        #[cfg(test)]
        let failure = self.failure;
        // The outcomes change the family of the commit's kind at most; the
        // journal, the rejections and the cursors change none.
        let declared = std::cell::Cell::new(read::Families::NONE);
        self.commit_lifecycle_declared(|db| {
            read::touched(db, &declared, read::published(kind), || -> Result<(), Error> {
            // The bookmarks whose identity this answer publishes for the first time.
            let mut published = std::collections::BTreeSet::new();
            // The production build has no per-entry fault injector.
            #[allow(clippy::unused_enumerate_index)]
            for (_index,(entry,outcome)) in j.artifact.record().entries.iter().zip(&outcomes).enumerate(){match outcome {
                commits::Outcome::Accepted(server)=>{
                    if kind==Kind::Settings {
                    settings::sync::accepted(db,&entry.snapshot,server,revision,|_i| {
                        #[cfg(test)] tests::fail(failure,tests::Failure::SyncSetting(_i))?;
                        Ok(())
                    })?;
                    }else{
                        let first = bookmarks::ties::first_publication(db,&entry.snapshot)?;
                        owner::accepted(db,&j,&entry.snapshot,server,response.received.wall_ms.max(0))?;
                        published.extend(first);
                    }
                    rejections::accepted(db,entry)?;
                },
                commits::Outcome::InvalidMessage=>{
                    if !entry.snapshot.deleted {blocked |= rejections::invalid(db,entry)?;}
                    if kind==Kind::Settings {
                    db.execute("UPDATE entity_cursors SET server_id=NULL,server_version=0,server_payload=NULL,server_provenance=NULL WHERE kind=1 AND identity=? AND server_version<=? AND server_id IS ?",params![entry.snapshot.key.identity,entry.snapshot.base_server_version,entry.snapshot.base_server_id])?;
                    }else{owner::invalid(db,&j,&entry.snapshot,response.received.wall_ms.max(0))?;}
                },
                commits::Outcome::Conflict {..}=>if kind==Kind::Settings {settings::sync::harvest(db,&entry.snapshot,outcome)?;}else{owner::harvest(db,&entry.snapshot,outcome)?;},
                _=>{},
            }
                #[cfg(test)] if kind!=Kind::Settings {tests::fail(failure,tests::Failure::SyncMetadataReceipt(_index))?;}
            }
            // Equal ranks are ordered by identity; a row that has just gained
            // its published one takes its place among the rows of its rank.
            bookmarks::ties::settle(db,&published,revision)
            })?;
            journal::save(db,&j,journal::Status::OutcomeUnknown,attempt.number,|_i| {
                #[cfg(test)] tests::fail(failure,tests::Failure::SyncCommit(_i))?;
                Ok(())
            })?;
            read::touched(db, &declared, read::METADATA_DELETION, || metadata::deletion::after_pull(db,response.received.wall_ms,active.state.full_replay_complete))?;
            if kind==Kind::Settings && outcomes.iter().any(|o|matches!(o,commits::Outcome::Accepted(_))) {arrivals::reconcile_settings_cursor(db)?;}
            if kind!=Kind::Settings && outcomes.iter().any(|o|matches!(o,commits::Outcome::Accepted(_))) {arrivals::reconcile_metadata_cursors(db)?;}
            if outcomes.iter().any(|o|matches!(o,commits::Outcome::Conflict {..}|commits::Outcome::InvalidMessage)) && (if kind==Kind::Settings {missing_baseline(db)?}else{owner::missing_baseline(db,kind)?}) {
                arm_replay(db,kind==Kind::Settings)?;
                replay=true;
                #[cfg(test)] tests::fail(failure,tests::Failure::SyncReplay)?;
            }
            settings::validate(db,revision)?;
            rejections::validate(db)?;
            Ok(None)
        }, |db| {super::validate(db)?; crate::data::rules::validate(db,header(db)?.0)?; if kind == Kind::Pin { pins::publication::validate_receipt(db)?; } Ok(())}, &declared)?;
        active.publication.pending = None;
        active.state = read_state(&self.db)?.ok_or(Error::InvalidData)?;
        if outcomes
            .iter()
            .all(|o| matches!(o, commits::Outcome::Accepted(_)))
        {
            if kind == Kind::Settings {
                active.publication.settings_done = true;
            }
            self.sync_session.active = Some(active);
            return Ok(Progress::Accepted);
        }
        let conflicts = if kind == Kind::Settings {
            &mut active.publication.conflicts
        } else {
            &mut active.publication.section_conflicts[sections::index(kind)?]
        };
        if outcomes
            .iter()
            .any(|o| matches!(o, commits::Outcome::Conflict { .. }))
            && *conflicts == 0
        {
            *conflicts = 1;
            if kind != Kind::Settings {
                let index = sections::index(kind)?;
                active.publication.section_after[index] = None;
                active.publication.section_retry[index] = Some(
                    j.artifact
                        .record()
                        .entries
                        .iter()
                        .zip(&outcomes)
                        .filter_map(|(e, o)| {
                            matches!(o, commits::Outcome::Conflict { .. })
                                .then_some(e.snapshot.key.identity.clone())
                        })
                        .collect(),
                );
                if kind == Kind::Bookmark {
                    for id in active.publication.section_retry[index]
                        .as_ref()
                        .ok_or(Error::InvalidData)?
                    {
                        active.publication.bookmark_attempted.remove(id);
                    }
                }
            }
            let round = active.round.as_mut().ok_or(Error::StaleSession)?;
            if replay {
                round.replay_armed()
            } else {
                round.require_pull()
            }
            .map_err(Error::SyncRound)?;
            if round.phase() == round::Phase::BudgetExhausted {
                return Ok(Progress::RetryLater);
            }
            self.sync_session.active = Some(active);
            Ok(Progress::PullRequired)
        } else {
            Ok(if blocked {
                Progress::Blocked(Block::RepairRequired)
            } else {
                Progress::RetryLater
            })
        }
    }
}
