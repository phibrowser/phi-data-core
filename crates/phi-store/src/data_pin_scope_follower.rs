//! Serialized scope following. Hosts wake this owner; they never choose its
//! target or persist retry state. Successful writes use the ordinary Apply path.
use super::*;
#[path = "data_pin_scope_wait.rs"]
mod wait;
pub use wait::Dependency;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Trigger {
    Wake,
    ExplicitRetry,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Failure {
    Blocked(Rejection),
    Busy,
    Storage(Option<i32>),
    Exhausted,
    Clock,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Waiting {
    pub pending: Pending,
    pub failure: Failure,
    pub attempts: u64,
    pub retry_at_ms: u64,
    pub observed_revision: StoreRevision,
    pub dependencies: Vec<Dependency>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Progress {
    Stable,
    Applied {
        operation: OperationId,
        revision: StoreRevision,
    },
    RepairRequired {
        case: OperationId,
        evidence_digest: [u8; 32],
    },
    Waiting(Waiting),
}
#[derive(Default)]
pub(in crate::data) struct Session {
    observed_ms: u64,
    waiting: Option<Waiting>,
    /// Whether the last attempt's final planning stage refused for size; reset
    /// at the start of every attempt (owner decision 2026-10-31).
    size_refused: bool,
}
impl Session {
    fn observe(&mut self, now: u64) -> Result<(), Error> {
        if now < self.observed_ms {
            return Err(Error::Clock);
        }
        self.observed_ms = now;
        Ok(())
    }
    fn settle(&mut self) {
        self.waiting = None;
    }
    fn failed(
        &mut self,
        pending: Pending,
        failure: Failure,
        now: u64,
        observed_revision: StoreRevision,
        dependencies: Vec<Dependency>,
    ) -> Progress {
        let attempts = self
            .waiting
            .as_ref()
            .map_or(1, |w| w.attempts.saturating_add(1));
        let delay = (5_000_u64 << (attempts - 1).min(6)).min(300_000);
        let waiting = Waiting {
            pending,
            failure,
            attempts,
            retry_at_ms: now.saturating_add(delay),
            observed_revision,
            dependencies,
        };
        self.waiting = Some(waiting.clone());
        Progress::Waiting(waiting)
    }
}
fn operation(store: StoreId, pending: &Pending) -> OperationId {
    let mut hash = Sha256::new();
    hash.update(b"phi-pin-scope-follower-apply-v1\0");
    hash.update(store.as_bytes());
    hash.update(pending.operation.as_bytes());
    hash.update(pending.revision.get().to_be_bytes());
    let digest: [u8; 32] = hash.finalize().into();
    OperationId::from_bytes(digest[..16].try_into().expect("fixed digest"))
}
impl Store<'_, '_> {
    /// Wake after mount, a desired choice, round start or the returned deadline.
    /// The account driver supplies monotonic time and schedules the next wake.
    /// No target or owner hint crosses the boundary. Mount and command tokens
    /// fence account switching; the mutable borrow serializes each whole attempt.
    pub fn follow_pin_scope(
        &mut self,
        token: MountToken,
        monotonic_ms: u64,
        trigger: Trigger,
    ) -> Result<Progress, Error> {
        self.follow_pin_scope_at(token, monotonic_ms, trigger, None)
    }
    /// The Pin ID changes of one completed scope conversion, per target owner
    /// (wider splits, slice 4): old Pin ID → new Pin ID, so a host rebinds its
    /// live tabs. `operation` is the operation ID of an `ApplyPinScope`
    /// request, or the follower's derived operation that
    /// [`Progress::Applied`] names. Recomputed from the conversion's durable,
    /// immutable record, so every read (a lost answer, a retried request, a
    /// later mount) returns the same map. `None` when no conversion completed
    /// under that ID.
    pub fn pin_scope_id_changes(
        &self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Option<Vec<phi_core::pins::scope::IdChanges>>, Error> {
        self.ready(token)?;
        crate::data::scope_conversion::id_changes(&self.db, operation)
    }
    /// The operation of the store's last completed Pin scope conversion, the
    /// newest kind-31 record, for a host that missed the event of the mount
    /// that applied it: [`Self::pin_scope_id_changes`] with it answers the
    /// IDs that changed. `None` when no conversion completed in this store.
    pub fn last_pin_scope_conversion(
        &self,
        token: MountToken,
    ) -> Result<Option<OperationId>, Error> {
        self.ready(token)?;
        crate::data::scope_conversion::last_operation(&self.db)
    }
    /// The one bounded exception to the pending-choice hold (owner decision
    /// 2026-10-31): immediately before Apply, held remote deaths of claimed
    /// source Pins land through the ordinary stable-scope death transaction in
    /// the still-actual scope, in their own lifecycle commit. A crash before
    /// Apply leaves the same state as a death that landed before the choice;
    /// Apply then re-plans. Held partner input of a claimed, waiting source
    /// lands the same way (owner decision 2026-10-31), then a held newer version
    /// of a claimed source whose edit was rejected (R-g2-3), then the exact echo
    /// of a source claim's current association (M4 review fix, 2026-11-04),
    /// then a held revival of a dead Pin of the still-actual scope (review
    /// R-g2-1c, E2); other held input stays held.
    /// Slice 4c: before a choice applies, a backup of the target scope whose
    /// every copy the user deleted ends as a local deletion of its own wire
    /// identity, as the legacy client deletes it, so the choice applies
    /// without a case and the Pin stays deleted (`pins::ended_backups`). A
    /// backup whose copies are merely unknown here is left to the case.
    fn end_deleted_backups(
        &mut self,
        actual: Scope,
        target: Scope,
        date: Option<LocalTimestamp>,
    ) -> Result<(), Error> {
        if actual == target {
            return Ok(());
        }
        let date = match date {
            Some(date) => date,
            None => {
                let duration = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|_| Error::Clock)?;
                LocalTimestamp::from_unix_seconds_and_nanoseconds(
                    i64::try_from(duration.as_secs()).map_err(|_| Error::Clock)?,
                    duration.subsec_nanos(),
                )
                .map_err(|_| Error::Clock)?
            }
        };
        let wall = date
            .to_wire_milliseconds(phi_core::timestamp::MillisecondRounding::NearestTiesAwayFromZero)
            .map_err(|_| Error::Clock)?;
        // A held remote death of a target backup's own identity (another
        // device ended it) lands on the backup first, in the backup's scope,
        // exactly as a held death of a source lands before Apply.
        let tx = self.db.unchecked_transaction()?;
        let landed = pins::land_source_deaths(&tx, target, wall, |_| Ok(()))?;
        tx.rollback()?;
        if landed {
            self.commit_lifecycle(|db| {
                if !pins::land_source_deaths(db, target, wall, |_| Ok(()))? {
                    return Err(Error::RecoveryRequired);
                }
                Ok(())
            })?;
        }
        let ended = pins::ended_backups::ended(&self.db, actual, target)?;
        if ended.is_empty() {
            return Ok(());
        }
        let floor = pins::ended_backups::floor(&self.db, &ended)?;
        let stamp = self.control.reserve(wall, floor)?;
        self.commit_lifecycle(|db| {
            if pins::ended_backups::ended(db, actual, target)? != ended {
                return Err(Error::RecoveryRequired);
            }
            pins::ended_backups::end(db, &ended, stamp, date)
        })
    }
    /// 2026-11-30 (the coordinator's ruling on the implementer's design, on
    /// the owner's decisions of 2026-11-25): before a choice applies, the kept
    /// backups of its target scope (rows of that scope without a sync
    /// identity, as a cleanup leaves them) meet the account's held copies of
    /// their identities (`pins::kept_backups`) and the held deaths of them
    /// (`pins::kept_deaths`, slice S6k's rule in the target scope), so the
    /// conversion does not wait on `LocalRecovery` for them. One
    /// transaction; the decision is recomputed inside it and must equal the
    /// one taken outside, else nothing is written and the next wake tries
    /// again.
    fn settle_kept_backups(&mut self, actual: Scope, target: Scope) -> Result<(), Error> {
        if actual == target {
            return Ok(());
        }
        let deaths = pins::kept_deaths::plan_scoped(&self.db, Some(target))?;
        let backups = pins::kept_backups::plan(&self.db, target)?;
        if deaths.is_empty() && backups.is_empty() {
            return Ok(());
        }
        let duration = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::Clock)?;
        let wall = i64::try_from(duration.as_millis()).map_err(|_| Error::Clock)?;
        let next = header(&self.db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
        match self.commit_lifecycle_checked(
            |db| {
                if pins::kept_deaths::plan_scoped(db, Some(target))? != deaths
                    || pins::kept_backups::plan(db, target)? != backups
                {
                    return Err(Error::UnsupportedState);
                }
                pins::kept_deaths::apply(db, &deaths, next, wall)?;
                pins::kept_backups::apply(db, &backups, next, wall)
            },
            |db| {
                pins::validate(db, header(db)?.0)?;
                Ok(())
            },
        ) {
            Err(Error::UnsupportedState) => Ok(()),
            other => other,
        }
    }
    fn land_held_source_deaths(
        &mut self,
        actual: Scope,
        date: Option<LocalTimestamp>,
    ) -> Result<(), Error> {
        if !self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE reason=5 AND disposition=3) OR EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND local_claim IS NOT NULL AND pending_partner_lineage IS NOT NULL) OR EXISTS(SELECT 1 FROM entity_cursors c JOIN live_rejections r ON r.kind=4 AND r.identity=c.identity WHERE c.kind=4 AND c.local_claim IS NOT NULL) OR EXISTS(SELECT 1 FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0) OR EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND local_claim IS NULL AND deleted_at_ms IS NOT NULL)",
            [],
            |r| r.get::<_, bool>(0),
        )? {
            return Ok(());
        }
        let date = match date {
            Some(date) => date,
            None => {
                let duration = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|_| Error::Clock)?;
                LocalTimestamp::from_unix_seconds_and_nanoseconds(
                    i64::try_from(duration.as_secs()).map_err(|_| Error::Clock)?,
                    duration.subsec_nanos(),
                )
                .map_err(|_| Error::Clock)?
            }
        };
        let wall = date
            .to_wire_milliseconds(phi_core::timestamp::MillisecondRounding::NearestTiesAwayFromZero)
            .map_err(|_| Error::Clock)?;
        #[cfg(test)]
        let failure = self.failure;
        // A rolled-back dry run decides whether any death lands, so a wake with
        // nothing to land does not advance the revision.
        let tx = self.db.unchecked_transaction()?;
        let landed = pins::land_source_deaths(&tx, actual, wall, |_| Ok(()))?;
        tx.rollback()?;
        if landed {
            self.commit_lifecycle(|db| {
                if !pins::land_source_deaths(db, actual, wall, |_i| {
                    #[cfg(test)]
                    crate::data::tests::fail(failure, crate::data::tests::Failure::SyncPin(_i))?;
                    Ok(())
                })? {
                    return Err(Error::RecoveryRequired);
                }
                Ok(())
            })?;
        }
        // Owner decision 2026-10-31: held partner input completing a claimed
        // source's split pair lands the same way, so the wait ends without Cancel.
        // Review R-g2-3: so does a held newer version of a claimed source whose
        // local edit the service rejected (its gate stays with the edit).
        // M4 review fix (2026-11-04): last, an exact echo of a source claim's
        // current association, such as this device's own accepted write after
        // a lost response, closes that claim before Apply.
        type Landing = fn(
            &Connection,
            Scope,
            i64,
            &mut dyn FnMut(usize) -> Result<(), Error>,
        ) -> Result<bool, Error>;
        // Review R-g2-1c (E2, receiving side): last, a held revival of a dead
        // Pin of the still-actual scope.
        let landings: [Landing; 4] = [
            |db, scope, wall, after| pins::land_source_partners(db, scope, wall, after),
            |db, scope, wall, after| pins::land_source_rejections(db, scope, wall, after),
            |db, scope, wall, after| pins::land_source_echoes(db, scope, wall, after),
            |db, scope, wall, after| pins::land_source_revivals(db, scope, wall, after),
        ];
        for landing in landings {
            let tx = self.db.unchecked_transaction()?;
            let landed = landing(&tx, actual, wall, &mut |_| Ok(()))?;
            tx.rollback()?;
            if !landed {
                continue;
            }
            self.commit_lifecycle(|db| {
                if !landing(db, actual, wall, &mut |_i| {
                    #[cfg(test)]
                    crate::data::tests::fail(failure, crate::data::tests::Failure::SyncPin(_i))?;
                    Ok(())
                })? {
                    return Err(Error::RecoveryRequired);
                }
                Ok(())
            })?;
        }
        Ok(())
    }
    pub(in crate::data) fn follow_pin_scope_at(
        &mut self,
        token: MountToken,
        now: u64,
        trigger: Trigger,
        date: Option<LocalTimestamp>,
    ) -> Result<Progress, Error> {
        self.ready(token)?;
        self.pin_scope_follower.observe(now)?;
        let Some((pending, actual)) =
            state(&self.db)?.and_then(|s| s.pending.map(|p| (p, s.actual)))
        else {
            self.pin_scope_follower.settle();
            return Ok(Progress::Stable);
        };
        if trigger == Trigger::Wake
            && let Some(waiting) = &self.pin_scope_follower.waiting
            && waiting.pending == pending
            && waiting.observed_revision.get() == header(&self.db)?.0
            && now < waiting.retry_at_ms
        {
            return Ok(Progress::Waiting(waiting.clone()));
        }
        let request = Request {
            store: self.token.store,
            operation: operation(self.token.store, &pending),
            expected_revision: None,
            command: Command::ApplyPinScope(phi_core::pins::scope::ApplyScope {
                transition: pending.operation,
                desired_revision: pending.revision,
            }),
        };
        // A full read-only preflight keeps blocked automatic wakes from adding
        // rejected receipts or reserving clocks. execute rechecks the same gates.
        self.pin_scope_follower.size_refused = false;
        // Source revival before Apply (review R-g2-1c, E2, 2026-11-04): a
        // claimed source whose consumed remote death left an owed revival
        // publishes it in the still-actual scope first, so both death orders
        // reach one state. The follower waits on the publication/request owner.
        let mut revival = false;
        let attempt = (|| {
            self.settle_kept_backups(actual, pending.intent.target)?;
            self.land_held_source_deaths(actual, date)?;
            self.end_deleted_backups(actual, pending.intent.target, date)?;
            // Slice S6a: stable cases that hold the choice settle under the
            // fence, and the rest without a host decision end (status 6).
            self.clear_scope_blocking_cases()?;
            if !pins::publication::source_revivals(&self.db, actual)?.is_empty() {
                revival = true;
                return Ok(Err(Failure::Blocked(Rejection::ScopeApplicationBlocked)));
            }
            let tx = self.db.unchecked_transaction()?;
            let prepared = crate::data::plan(&tx, &request)?;
            tx.commit()?;
            match prepared {
                Err(reason) => return Ok(Err(Failure::Blocked(reason))),
                Ok(Some(Planned {
                    mutation: Mutation::ApplyPinScope(_),
                    ..
                })) => {}
                _ => return Err(Error::RecoveryRequired),
            }
            let outcome = match date {
                Some(date) => self.execute_at(token, &request, date)?,
                None => self.execute(token, &request)?,
            };
            match outcome {
                Outcome::Changed(revision) => Ok(Ok(revision)),
                _ => Err(Error::RecoveryRequired),
            }
        })();
        let failure = match attempt {
            Ok(Ok(revision)) => {
                self.pin_scope_follower.settle();
                return Ok(Progress::Applied {
                    operation: request.operation,
                    revision,
                });
            }
            Ok(Err(reason)) => reason,
            Err(Error::Busy) => Failure::Busy,
            Err(Error::Storage(code)) => Failure::Storage(code),
            Err(Error::Exhausted) => Failure::Exhausted,
            Err(Error::Clock) => Failure::Clock,
            // In particular, commit-unknown must leave the Store fenced and
            // require receipt recovery on a new mount, never an automatic retry.
            Err(error) => return Err(error),
        };
        // Whether the case planner itself cannot represent the blocked state:
        // only then is `LocalRecovery` a truthful owner (owner decision 2026-10-31).
        let mut unrepresentable = false;
        // The case planner found no case at all for a blocked conversion. With
        // held proven input and no other category this is the seed-NULL
        // collision shape of `LocalRecovery` (M4 G2 fixes, 2026-11-03).
        let mut no_case = false;
        // The current scope case that owns this wait, if any.
        let mut case = None;
        let failure = if failure == Failure::Blocked(Rejection::ScopeApplicationBlocked) && !revival
        {
            match self.capture_scope_case(token) {
                // Review G2-F4 (2026-11-03): the user is never prompted twice
                // for the same decision. A case is reported in the call that
                // durably records it; a changed evidence digest always records
                // a fresh linked case and so reports once. A later Wake on the
                // same undecided case waits on that decision without writing.
                // ExplicitRetry is the host's explicit request for the current
                // state and reports the case again.
                Ok(Some((record, created)))
                    if record.current
                        && record.decision.is_none()
                        && (created || trigger == Trigger::ExplicitRetry) =>
                {
                    self.pin_scope_follower.settle();
                    return Ok(Progress::RepairRequired {
                        case: record.case,
                        evidence_digest: record.digest,
                    });
                }
                // An already reported undecided case, or a recorded but still
                // unsupported choice: retain retry/backoff. Asking for a
                // second decision on the same case cannot help.
                Ok(Some((record, _))) => {
                    case = Some(record.case);
                    failure
                }
                Ok(None) => {
                    no_case = true;
                    failure
                }
                Err(Error::UnsupportedState) => {
                    unrepresentable = true;
                    failure
                }
                Err(Error::Busy) => Failure::Busy,
                Err(Error::Storage(code)) => Failure::Storage(code),
                Err(Error::Exhausted) => Failure::Exhausted,
                Err(Error::Clock) => Failure::Clock,
                Err(error) => return Err(error),
            }
        } else {
            failure
        };
        if failure == Failure::Blocked(Rejection::ScopeApplicationBlocked) && !revival {
            self.pin_scope_follower.size_refused =
                super::scope_conversion::refused_for_size(&self.db, &request)?;
        }
        let dependencies = if matches!(failure, Failure::Blocked(_))
            && self.pin_scope_follower.size_refused
        {
            // Owner decision 2026-10-31: a size refusal is classified before
            // any coarse observation; the request/size owner's exit is Cancel.
            vec![Dependency::RequestSize]
        } else if revival {
            // The owed revival is publication work until its request is
            // prepared, then request work until its outcome settles.
            let mut dependencies = wait::capture(&self.db, self.token.store, false, false, None)?;
            if !dependencies
                .iter()
                .any(|d| matches!(d, Dependency::RequestOutcome | Dependency::UnsentRequest))
            {
                dependencies.insert(0, Dependency::UnsentRequest);
            }
            dependencies
        } else if matches!(failure, Failure::Blocked(_)) {
            wait::capture(&self.db, self.token.store, unrepresentable, no_case, case)?
        } else {
            Vec::new()
        };
        let observed_revision =
            StoreRevision::new(header(&self.db)?.0).map_err(|_| Error::InvalidData)?;
        Ok(self
            .pin_scope_follower
            .failed(pending, failure, now, observed_revision, dependencies))
    }
}
