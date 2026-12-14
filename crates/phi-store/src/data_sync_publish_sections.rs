//! Ordered typed sections sharing the exact prepared-transport journal.
use super::owner;
use super::*;
use phi_core::sync::prepared::EntityKey;
use std::collections::BTreeMap;

pub(super) fn index(kind: Kind) -> Result<usize, Error> {
    match kind {
        Kind::Profile => Ok(0),
        Kind::Space => Ok(1),
        Kind::Bookmark => Ok(2),
        Kind::Pin => Ok(3),
        Kind::Rule => Ok(4),
        _ => Err(Error::InvalidData),
    }
}
pub(super) fn family(j: &journal::Journal) -> Result<Kind, Error> {
    let kind = j
        .artifact
        .record()
        .entries
        .first()
        .ok_or(Error::InvalidData)?
        .snapshot
        .key
        .kind;
    if !matches!(
        kind,
        Kind::Settings | Kind::Profile | Kind::Space | Kind::Bookmark | Kind::Pin | Kind::Rule
    ) || j
        .artifact
        .record()
        .entries
        .iter()
        .any(|e| e.snapshot.key.kind != kind)
    {
        return Err(Error::UnsupportedState);
    }
    Ok(kind)
}
fn candidates(db: &Connection, kind: Kind) -> Result<Vec<journal::Journal>, Error> {
    let mut q=db.prepare("SELECT DISTINCT b.batch_uuid FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE c.kind=? AND b.status IN (0,1,3) ORDER BY b.batch_uuid")?;
    let mut rows = q.query([kind as u8])?;
    let mut found = vec![];
    while let Some(r) = rows.next()? {
        if found.len() == 200_000 {
            return Err(Error::InvalidData);
        }
        let b: Vec<u8> = r.get(0)?;
        let batch = BatchId::from_bytes(b.try_into().map_err(|_| Error::InvalidData)?);
        let j = journal::read(db, batch)?.ok_or(Error::InvalidData)?;
        if family(&j)? != kind {
            return Err(Error::InvalidData);
        }
        found.push(j);
    }
    Ok(found)
}
fn dependencies(db: &Connection, snapshot: &Snapshot) -> Result<bool, Error> {
    for key in &snapshot.dependencies {
        if !owner::confirmed(db, key)? {
            return Ok(false);
        }
    }
    Ok(true)
}
fn matches_current(db: &Connection, active: &Active, j: &journal::Journal) -> Result<bool, Error> {
    if active.publication.section_done[index(family(j)?)?] {
        return Ok(false);
    }
    // This is settlement of an already dispatched exact request. Newer held
    // data may depend on its outcome; requiring that data to land first deadlocks
    // recovery. Context, current authorization, key and ordering still gate it.
    if j.status == journal::Status::OutcomeUnknown {
        return Ok(true);
    }
    if family(j)? == Kind::Bookmark
        && j.artifact.record().entries[0].snapshot.deleted
        && !bookmarks::tombstones::matches_current(db, j)?
    {
        return Ok(false);
    }
    for entry in &j.artifact.record().entries {
        if owner::held(db, &entry.snapshot.key)? || !dependencies(db, &entry.snapshot)? {
            return Ok(false);
        }
        if j.status != journal::Status::OutcomeUnknown
            && owner::snapshot(db, &entry.snapshot.key)?.is_none_or(|s| !same(&s, &entry.snapshot))
        {
            return Ok(false);
        }
    }
    Ok(true)
}
pub(super) fn dispatchable(
    db: &Connection,
    active: &Active,
    j: &journal::Journal,
) -> Result<(), Error> {
    if family(j)? == Kind::Pin
        && j.status != journal::Status::OutcomeUnknown
        && !pins::publication::current(db, active.pin_scope)?
    {
        return Err(Error::StaleSession);
    }
    if family(j)? == Kind::Rule {
        owned_rules::publication::dispatchable(db, j)?;
    }
    if family(j)? == Kind::Bookmark && j.artifact.record().entries[0].snapshot.deleted {
        bookmarks::tombstones::dispatchable(db, j)?;
    }
    if family(j)? == Kind::Pin && j.artifact.record().entries[0].snapshot.deleted {
        pins::publication::tombstones::dispatchable(db, j)?;
    }
    if matches_current(db, active, j)? {
        Ok(())
    } else {
        Err(Error::StaleSession)
    }
}

impl Store<'_, '_> {
    fn revoke_sync_pins(&mut self, recovery_only: bool) -> Result<bool, Error> {
        if recovery_only {
            return Ok(false);
        }
        let Some(plan) = pins::plan_revocations(&self.db)? else {
            return Ok(false);
        };
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::Clock)?;
        let wall = i64::try_from(wall.as_millis()).map_err(|_| Error::Clock)?;
        #[cfg(test)]
        let failure = self.failure;
        // Pins that yielded their claim.
        self.commit_lifecycle_as(
            read::PIN_LANDING,
            |db| {
                pins::revoke_yielded(db, &plan, wall, |_ordinal| {
                    #[cfg(test)]
                    tests::fail(failure, tests::Failure::SyncPinRevocation(_ordinal))?;
                    Ok(())
                })
            },
            |db| {
                validate_local_subset(db)?;
                validate(db).map(|_| ())
            },
        )?;
        Ok(true)
    }
    /// Core chooses settings, Profiles, Spaces, then the admitted owned sections.
    /// A blocked unrelated section is visited so independent later work can run.
    /// Callers cannot choose a kind or bypass its dependency/receipt owner.
    pub fn prepare_sync_next(
        &mut self,
        token: MountToken,
        handle: &Handle,
        operation: OperationId,
        private: &DevicePrivateKey,
    ) -> Result<Preparation, Error> {
        self.a23_dispatch_guard()?;
        self.round_step(|store| store.prepare_sync_next_step(token, handle, operation, private))
    }
    fn prepare_sync_next_step(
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
        let active = self.take_sync(handle)?;
        gate(&self.db, &active)?;
        if active.recovery_only
            && !self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE status=1)",
                [],
                |r| r.get::<_, bool>(0),
            )?
        {
            self.sync_session.active = Some(active);
            return Ok(Preparation::Blocked(Block::MappingPaused));
        }
        let settings_done = active.publication.settings_done;
        self.sync_session.active = Some(active);
        let mut last_block = None;
        if !settings_done {
            match self.prepare_sync_settings(token, handle, operation, private)? {
                ready @ Preparation::Ready(_) => return Ok(ready),
                Preparation::Blocked(block) => {
                    last_block = Some(block);
                    let mut active = self.take_sync(handle)?;
                    active.publication.settings_done = true;
                    self.sync_session.active = Some(active);
                }
                Preparation::NoChange => {}
                effect @ (Preparation::ObserveProfiles(_)
                | Preparation::RenameProfile(_)
                | Preparation::CheckProfileName(_)) => {
                    return Ok(effect);
                }
            }
        }
        for kind in [
            Kind::Profile,
            Kind::Space,
            Kind::Bookmark,
            Kind::Pin,
            Kind::Rule,
        ] {
            match self.prepare_section(token, handle, operation, private, kind)? {
                ready @ Preparation::Ready(_) => return Ok(ready),
                Preparation::Blocked(Block::MetadataPending) => {
                    return Ok(Preparation::Blocked(Block::MetadataPending));
                }
                Preparation::Blocked(block) => last_block = Some(block),
                Preparation::NoChange => {}
                effect @ (Preparation::ObserveProfiles(_)
                | Preparation::RenameProfile(_)
                | Preparation::CheckProfileName(_)) => {
                    return Ok(effect);
                }
            }
        }
        // An item that every section skipped for want of local state is no
        // success (M6-4a).
        if last_block.is_none() && local_state::missing(&self.db)? {
            return Ok(Preparation::Blocked(Block::LocalStateMissing));
        }
        Ok(last_block.map_or(Preparation::NoChange, Preparation::Blocked))
    }

    fn prepare_section(
        &mut self,
        token: MountToken,
        handle: &Handle,
        operation: OperationId,
        private: &DevicePrivateKey,
        kind: Kind,
    ) -> Result<Preparation, Error> {
        let mut active = self.take_sync(handle)?;
        gate(&self.db, &active)?;
        if active.recovery_only && !self.db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches b JOIN prepared_commits c ON b.batch_uuid=c.batch_uuid WHERE b.status=1 AND c.kind=?)", [kind as u8], |r|r.get::<_,bool>(0))? {
            self.sync_session.active=Some(active);
            return Ok(Preparation::NoChange);
        }
        let section = index(kind)?;
        if (kind == Kind::Rule && active.publication.rule_published >= 250)
            || (kind == Kind::Pin && active.publication.pin_published >= 250)
            || (kind == Kind::Bookmark
                && active.publication.bookmark_published >= 250
                && active.publication.bookmark_deletion_slice.is_none())
        {
            active.publication.section_done[section] = true;
            self.sync_session.active = Some(active);
            return Ok(Preparation::NoChange);
        }

        if active.publication.section_done[section] {
            let block = active.publication.section_block[section];
            self.sync_session.active = Some(active);
            return Ok(block.map_or(Preparation::NoChange, Preparation::Blocked));
        }
        if kind == Kind::Space && !active.space_done {
            self.sync_session.active = Some(active);
            return Ok(Preparation::Blocked(Block::MetadataPending));
        }
        let mut retained = candidates(&self.db, kind)?;
        let pin_blocked =
            kind == Kind::Pin && !pins::publication::current(&self.db, active.pin_scope)?;
        // A core before the split on any 413 (2026-12-11) held a request whose
        // only attempt got a generic 413, and never sent it again. The first
        // section of a round that works on it splits it as a split at
        // response time would have, with no request, in one transaction: the
        // section owns the publication of its journals, and a round has
        // the Pin scope and the dispatch rules that its children then meet.
        // A round that only recovers, and a Pin section behind its scope,
        // leave it held until a round that may publish.
        if !pin_blocked && !active.recovery_only && retained.iter().any(rebatch::recoverable) {
            let held: Vec<_> = retained
                .iter()
                .filter(|j| rebatch::recoverable(j))
                .map(|j| j.artifact.record().context.batch)
                .collect();
            #[cfg(test)]
            let failure = self.failure;
            // Journals only.
            self.commit_lifecycle_as(
                read::Families::NONE,
                |db| {
                    for batch in &held {
                        let j = journal::read(db, *batch)?.ok_or(Error::InvalidData)?;
                        rebatch::recover(db, j, |_i| {
                            #[cfg(test)]
                            tests::fail(failure, tests::Failure::SyncRebatch(_i))?;
                            Ok(())
                        })?;
                    }
                    Ok(())
                },
                |_| Ok(()),
            )?;
            retained = candidates(&self.db, kind)?;
        }
        // A validated scope transition has revoked dispatch of these old-scope
        // reservations. Withdraw only requests that never reached dispatch; the
        // exact journal and every cursor/intent remain for their existing owners.
        // An opaque scope gate alone cannot authorize withdrawal.
        let obsolete_scope = if pin_blocked
            && retained
                .iter()
                .any(|j| j.status == journal::Status::Prepared)
        {
            match crate::data::pin_scope::state(&self.db) {
                Ok(state) => state.filter(|scope| scope.pending.is_some()),
                Err(Error::UnsupportedState) => None,
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        if let Some(scope) = obsolete_scope {
            let unsent = retained
                .iter()
                .filter(|j| j.status == journal::Status::Prepared)
                .map(|j| j.artifact.record().context.batch)
                .collect::<Vec<_>>();
            if !unsent.is_empty() {
                #[cfg(test)]
                let failure = self.failure;
                // Journals only.
                self.commit_lifecycle_as(
                    read::Families::NONE,
                    |db| {
                        if crate::data::pin_scope::state(db)?.as_ref() != Some(&scope) {
                            return Err(Error::StaleSession);
                        }
                        for batch in &unsent {
                            journal::withdraw_unsent(db, *batch, |_i| {
                                #[cfg(test)]
                                tests::fail(failure, tests::Failure::SyncCommit(_i))?;
                                Ok(())
                            })?;
                        }
                        Ok(())
                    },
                    |_| Ok(()),
                )?;
                retained = candidates(&self.db, kind)?;
            }
        }
        if pin_blocked
            && !retained
                .iter()
                .any(|j| j.status == journal::Status::OutcomeUnknown)
        {
            let nonempty = self.db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4) OR EXISTS(SELECT 1 FROM tab_rows WHERE row_kind=3)",[],|r|r.get::<_,bool>(0))?;
            active.publication.section_done[section] = true;
            // The section waits only for the Pin context (2026-11-30): its
            // own block, which a driver counts as neither finished nor failed.
            active.publication.section_block[section] = nonempty.then_some(Block::PinScope);
            self.sync_session.active = Some(active);
            return Ok(if nonempty {
                Preparation::Blocked(Block::PinScope)
            } else {
                Preparation::NoChange
            });
        }
        // A never-dispatched child may retire only when its context/intent is
        // obsolete. Temporary held arrivals or unresolved dependencies retain
        // its exact reservation; neither grants a new request.
        let mut obsolete = Vec::new();
        for j in &retained {
            if pin_blocked || j.status != journal::Status::Prepared {
                continue;
            }
            if j.artifact.record().context.parent.is_none() {
                // A whole unsent request with no remaining publication intent
                // has no replacement transaction to retire it. Preserve held
                // dependencies; otherwise withdraw before reporting NoChange.
                // Requests with any replacement still retire atomically with
                // that replacement below.
                let mut empty = true;
                for entry in &j.artifact.record().entries {
                    let key = &entry.snapshot.key;
                    if owner::held(&self.db, key)? || !dependencies(&self.db, &entry.snapshot)?
                        || owner::snapshot(&self.db, key)?.is_some()
                        || self.db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=? AND identity=? AND pending_inbound IS NOT NULL)",params![key.kind as u8,key.identity],|r|r.get::<_,bool>(0))? {
                        empty = false;
                        break;
                    }
                }
                if empty {
                    obsolete.push(j.artifact.record().context.batch);
                }
                continue;
            }
            rebatch::validate(&self.db, j)?;
            let mut changed = context(&active, j).is_err();
            for entry in &j.artifact.record().entries {
                let key = &entry.snapshot.key;
                if owner::held(&self.db, key)? || !dependencies(&self.db, &entry.snapshot)?
                    || self.db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=? AND identity=? AND pending_inbound IS NOT NULL)",params![key.kind as u8,key.identity],|r|r.get::<_,bool>(0))? { continue; }
                changed |=
                    owner::snapshot(&self.db, key)?.is_none_or(|s| !same(&s, &entry.snapshot));
            }
            if changed {
                obsolete.push(j.artifact.record().context.batch);
            }
        }
        if !obsolete.is_empty() {
            // Journals only.
            self.commit_lifecycle_as(
                read::Families::NONE,
                |db| {
                    for batch in &obsolete {
                        let mut j = journal::read(db, *batch)?.ok_or(Error::InvalidData)?;
                        if j.artifact.record().context.parent.is_none() {
                            journal::withdraw_unsent(db, *batch, |_| Ok(()))?;
                            continue;
                        }
                        j.status = journal::Status::AbandonedUnsent;
                        journal::save(db, &j, journal::Status::Prepared, 0, |_| Ok(()))?;
                        rebatch::validate(db, &j)?;
                    }
                    Ok(())
                },
                |_| Ok(()),
            )?;
            retained = candidates(&self.db, kind)?;
        }
        let unknown: Vec<_> = retained
            .iter()
            .enumerate()
            .filter_map(|(i, j)| (j.status == journal::Status::OutcomeUnknown).then_some(i))
            .collect();
        if unknown.len() > 1 {
            return Err(Error::RecoveryRequired);
        }
        let mut selected = unknown.first().copied();
        if let Some(i) = selected
            && !rebatch::ordered(&self.db, &retained[i])?
        {
            return Err(Error::RecoveryRequired);
        }
        if selected.is_none() {
            for (i, j) in retained.iter().enumerate() {
                if matches!(kind, Kind::Rule | Kind::Pin)
                    && j.artifact.record().entries.iter().any(|e| {
                        e.snapshot.deleted
                            == if kind == Kind::Pin {
                                active.publication.pin_live_phase
                            } else {
                                active.publication.rule_live_phase
                            }
                    })
                {
                    continue;
                }
                if matches!(
                    j.status,
                    journal::Status::Prepared | journal::Status::Oversized
                ) && (j.status == journal::Status::Oversized || context(&active, j).is_ok())
                    && matches_current(&self.db, &active, j)?
                    && rebatch::ordered(&self.db, j)?
                {
                    selected = Some(i);
                    break;
                }
            }
        }
        let mut blocked = active.publication.section_block[section];
        let j = if let Some(i) = selected {
            let j = retained.swap_remove(i);
            if j.status != journal::Status::Oversized && context(&active, &j).is_err() {
                active.publication.section_done[section] = true;
                active.publication.section_block[section] = Some(Block::RetiredContext);
                self.sync_session.active = Some(active);
                return Ok(Preparation::Blocked(Block::RetiredContext));
            }
            if j.status == journal::Status::Oversized || !matches_current(&self.db, &active, &j)? {
                let block = if j.status == journal::Status::Oversized {
                    Block::Oversized
                } else {
                    Block::HeldArrival
                };
                active.publication.section_done[section] = true;
                active.publication.section_block[section] = Some(block);
                self.sync_session.active = Some(active);
                return Ok(Preparation::Blocked(block));
            }
            j
        } else {
            if kind == Kind::Pin && self.revoke_sync_pins(active.recovery_only)? {
                self.sync_session.active = Some(active);
                return Ok(Preparation::Blocked(Block::MetadataPending));
            }
            if kind == Kind::Pin && !active.recovery_only {
                let finalizations =
                    pins::publication::tombstones::unassociated::candidates(&self.db)?;
                if !finalizations.is_empty() {
                    let wall = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_err(|_| Error::Clock)?;
                    let wall = i64::try_from(wall.as_millis()).map_err(|_| Error::Clock)?;
                    #[cfg(test)]
                    let failure = self.failure;
                    // Pin deletions that finalize.
                    self.commit_lifecycle_as(
                        read::PIN_LANDING,
                        |db| {
                            let mut _writes = 0;
                            pins::publication::tombstones::unassociated::apply(
                                db,
                                &finalizations,
                                wall,
                                || {
                                    _writes += 1;
                                    #[cfg(test)]
                                    tests::fail(
                                        failure,
                                        tests::Failure::SyncPinUnassociated(_writes),
                                    )?;
                                    Ok(())
                                },
                            )
                        },
                        pins::publication::validate_receipt,
                    )?;
                    self.sync_session.active = Some(active);
                    return Ok(Preparation::Blocked(Block::MetadataPending));
                }
            }
            if kind == Kind::Bookmark && !active.recovery_only {
                let revoked = bookmarks::revival::revocations(&self.db)?;
                if !revoked.is_empty() {
                    let wall = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_err(|_| Error::Clock)?;
                    let clock = self.control.state()?;
                    let clock = bookmarks::RepairClock {
                        wall: i64::try_from(wall.as_millis()).map_err(|_| Error::Clock)?,
                        offset: clock.wall_offset,
                        high: clock.high_water,
                    };
                    #[cfg(test)]
                    let failure = self.failure;
                    // Revoked bookmark revivals.
                    self.commit_lifecycle_declared(
                        |db| {
                            bookmarks::revival::revoke(db, &revoked, clock, |_i| {
                                #[cfg(test)]
                                tests::fail(failure, tests::Failure::SyncBookmark(_i))?;
                                Ok(())
                            })
                        },
                        |db| {
                            validate_local_subset(db)?;
                            validate(db).map(|_| ())
                        },
                        &std::cell::Cell::new(read::BOOKMARK_LANDING),
                    )?;
                    self.sync_session.active = Some(active);
                    return Ok(Preparation::Blocked(Block::MetadataPending));
                }
            }
            if kind == Kind::Profile && !active.recovery_only {
                self.sync_session.active = Some(active);
                if !metadata::names::reclaim::owns_operation(&self.db, operation)? {
                    match self.prepare_sync_profile_convergence(token, handle, operation)? {
                        metadata::names::ConvergencePreparation::ObserveProfiles(a) => {
                            return Ok(Preparation::ObserveProfiles(a));
                        }
                        metadata::names::ConvergencePreparation::Effect(effect) => {
                            return Ok(Preparation::RenameProfile(effect));
                        }
                        metadata::names::ConvergencePreparation::Oversized => {
                            blocked = Some(Block::Oversized)
                        }
                        metadata::names::ConvergencePreparation::ClockExhausted => {
                            blocked = Some(Block::ClockExhausted)
                        }
                        metadata::names::ConvergencePreparation::NoChange => {}
                    }
                }
                match self.prepare_sync_profile_reclaim(token, handle, operation)? {
                    metadata::names::reclaim::Preparation::ObserveProfiles(a) => {
                        return Ok(Preparation::ObserveProfiles(a));
                    }
                    metadata::names::reclaim::Preparation::Check(q) => {
                        return Ok(Preparation::CheckProfileName(q));
                    }
                    metadata::names::reclaim::Preparation::Effect(e) => {
                        return Ok(Preparation::RenameProfile(e));
                    }
                    metadata::names::reclaim::Preparation::Oversized => {
                        blocked = Some(Block::Oversized)
                    }
                    metadata::names::reclaim::Preparation::NoChange => {}
                }
                active = self.take_sync(handle)?;
            }
            if kind == Kind::Space
                && !active.publication.space_initial_done
                && !active.recovery_only
            {
                let plan = metadata::initial_spaces::prepare(
                    &self.db,
                    active.publication.space_initial_after.as_deref(),
                )?;
                if plan.changes() {
                    #[cfg(test)]
                    let failure = self.failure;
                    // The first Spaces of the account.
                    self.commit_lifecycle_as(
                        read::SPACE_MATERIALIZATION,
                        |db| {
                            metadata::initial_spaces::apply(
                                db,
                                &plan,
                                #[cfg(test)]
                                failure,
                            )
                        },
                        |db| {
                            metadata::validate(db)?;
                            pairing::validate_sync_state(db)?;
                            pairing::space_state(db)?;
                            pins::validate(db, header(db)?.0)?;
                            Ok(())
                        },
                    )?;
                }
                let progress = plan.progress;
                active.publication.space_initial_after = progress.after;
                active.publication.space_initial_done = !progress.more;
                active.publication.section_block[section] = progress.blocked.or(blocked);
                blocked = active.publication.section_block[section];
                if progress.more {
                    self.sync_session.active = Some(active);
                    return Ok(Preparation::Blocked(Block::MetadataPending));
                }
            }
            let mut q=self.db.prepare("SELECT identity FROM (SELECT identity FROM entity_cursors WHERE kind=? AND (?<>5 OR pending_delete=?) UNION SELECT m.global_uuid AS identity FROM profile_mappings m JOIN profiles p ON p.local_id=m.local_id WHERE ?=6 AND p.availability=0) WHERE identity>? ORDER BY identity LIMIT 26")?;
            let mut identities = q
                .query_map(
                    params![
                        kind as u8,
                        kind as u8,
                        !active.publication.rule_live_phase,
                        kind as u8,
                        active.publication.section_after[section]
                            .as_deref()
                            .unwrap_or_default()
                    ],
                    |r| r.get::<_, Vec<u8>>(0),
                )?
                .collect::<Result<Vec<_>, _>>()?;
            drop(q);
            let mut fresh_snapshots = BTreeMap::new();
            if kind == Kind::Pin {
                let next = pins::publication::candidates(
                    &self.db,
                    active.publication.section_after[section].as_deref(),
                    active.publication.section_retry[section].as_ref(),
                    active.publication.pin_live_phase,
                )?;
                identities = next.identities;
                fresh_snapshots = next.fresh;
            }
            if kind == Kind::Bookmark {
                // Recompute after every actual ACK. A lexicographic offset can
                // permanently skip a child encountered before its new parent.
                let deferred_ready = std::cell::Cell::new(false);
                let next = bookmarks::publication::candidates(
                    &self.db,
                    &active.publication.bookmark_attempted,
                    active.publication.section_retry[section].as_ref(),
                    250usize.saturating_sub(active.publication.bookmark_published),
                    &bookmarks::claims::Context {
                        store: token.store,
                        operation,
                        deferred_owners: &active.publication.bookmark_deferred,
                        oversized_rows: &active.publication.bookmark_oversized_rows,
                        deferred_ready: &deferred_ready,
                    },
                    active.publication.bookmark_deletion_slice.as_ref(),
                    !active.publication.bookmark_deletion_selected,
                )?;
                active.publication.bookmark_deferred_ready |= deferred_ready.get();
                if next.deletion_slice.is_some() {
                    active.publication.bookmark_deletion_selected = true;
                }
                active.publication.bookmark_deletion_slice = next.deletion_slice;
                identities = next.identities;
                fresh_snapshots = next.fresh;
                if next.blocked.is_some() {
                    blocked = next.blocked;
                } else if blocked == Some(Block::Dependency) {
                    blocked = None;
                }
            }
            let mut initial_more = false;
            if kind == Kind::Profile {
                let keys: Vec<_> = identities
                    .iter()
                    .take(25)
                    .map(|identity| EntityKey {
                        kind,
                        identity: identity.clone(),
                    })
                    .collect();
                let mut missing = Vec::new();
                for key in keys {
                    if metadata::initial_profiles::needs_projection(&self.db, &key)? {
                        if owner::held(&self.db, &key)? {
                            blocked = Some(Block::HeldArrival)
                        } else {
                            missing.push(key)
                        }
                    }
                }
                if !missing.is_empty() {
                    if !metadata::initial_profiles::current(&active, &self.db)? {
                        let attempt = metadata::initial_profiles::capture(&mut active, &self.db)?;
                        self.sync_session.active = Some(active);
                        return Ok(Preparation::ObserveProfiles(attempt));
                    }
                    let plan = metadata::initial_profiles::prepare(&self.db, &active, &missing)?;
                    if plan.oversized {
                        blocked = Some(Block::Oversized);
                    }
                    if let Some(deferred) = &plan.deferred {
                        identities.retain(|id| id < deferred);
                        initial_more = true;
                    }
                    if plan.changes() {
                        #[cfg(test)]
                        let failure = self.failure;
                        // The first Profiles of the account.
                        self.commit_lifecycle_as(
                            read::METADATA_LANDING,
                            |db| {
                                metadata::initial_profiles::apply(db, &plan)?;
                                #[cfg(test)]
                                tests::fail(failure, tests::Failure::SyncProfileSeed)?;
                                Ok(())
                            },
                            |db| metadata::validate(db).map(|_| ()),
                        )?;
                    }
                }
            }
            let limit = if kind == Kind::Rule {
                (250 - active.publication.rule_published).min(25)
            } else if kind == Kind::Pin {
                250usize
                    .saturating_sub(active.publication.pin_published)
                    .min(25)
            } else if kind == Kind::Bookmark {
                if active.publication.bookmark_deletion_slice.is_some() {
                    25
                } else {
                    250usize
                        .saturating_sub(active.publication.bookmark_published)
                        .min(25)
                }
            } else {
                25
            };
            if kind == Kind::Rule {
                let deletions = owned_rules::publication::unblocked_deletions(
                    &self.db,
                    &identities[..identities.len().min(limit)],
                )?;
                if !deletions.is_empty() {
                    // Rule deletions that settle.
                    self.commit_lifecycle_as(
                        read::RULE_LANDING,
                        |db| owned_rules::publication::settle_deletions(db, &deletions),
                        owned_rules::validate,
                    )?;
                }
                let equal = owned_rules::publication::equal_intents(
                    &self.db,
                    &identities[..identities.len().min(limit)],
                )?;
                if !equal.is_empty() {
                    // Rules whose intent equals the account's.
                    self.commit_lifecycle_as(
                        read::RULE_LANDING,
                        |db| owned_rules::publication::settle_equal(db, &equal),
                        |db| {
                            crate::data::rules::validate(db, header(db)?.0)?;
                            Ok(())
                        },
                    )?;
                }
            }
            let mut more = identities.len() > limit || initial_more;
            let mut snapshots = vec![];
            let mut size = 0usize;
            for identity in identities.into_iter().take(limit) {
                let key = EntityKey { kind, identity };
                active.publication.section_after[section] = Some(key.identity.clone());
                if retained.iter().any(|j| {
                    j.artifact.record().context.parent.is_some()
                        && j.artifact
                            .record()
                            .entries
                            .iter()
                            .any(|e| e.snapshot.key == key)
                }) {
                    blocked = Some(Block::Dependency);
                    continue;
                }
                if active.publication.section_retry[section]
                    .as_ref()
                    .is_some_and(|keys| !keys.contains(&key.identity))
                {
                    continue;
                }
                let snapshot = match fresh_snapshots.remove(&key.identity) {
                    Some(s) => Some(s),
                    None => owner::snapshot(&self.db, &key)?,
                };
                let Some(snapshot) = snapshot else {
                    continue;
                };
                if !dependencies(&self.db, &snapshot)? {
                    blocked = Some(Block::Dependency);
                    continue;
                }
                if rejections::blocked(&self.db, &snapshot)? {
                    blocked = Some(Block::RepairRequired);
                    continue;
                }
                let bytes = snapshot.projection.as_ref().map_or(0, Vec::len);
                if size + bytes > wire::MAX_MESSAGE_BYTES {
                    active.publication.section_after[section] =
                        snapshots.last().map(|s: &Snapshot| s.key.identity.clone());
                    more = true;
                    break;
                }
                size += bytes;
                snapshots.push(snapshot);
            }
            active.publication.section_block[section] = blocked;
            if snapshots.is_empty() {
                if kind == Kind::Pin && !more && !active.publication.pin_live_phase {
                    active.publication.pin_live_phase = true;
                    active.publication.section_after[section] = None;
                    self.sync_session.active = Some(active);
                    return self.prepare_section(token, handle, operation, private, kind);
                }
                if kind == Kind::Rule && !more && !active.publication.rule_live_phase {
                    active.publication.rule_live_phase = true;
                    active.publication.section_after[section] = None;
                    self.sync_session.active = Some(active);
                    // At most one phase transition. Each phase still scans a
                    // bounded chunk; exact unknown transport precedes both.
                    return self.prepare_section(token, handle, operation, private, kind);
                }
                active.publication.section_done[section] = !more;
                active.publication.section_block[section] = blocked;
                self.sync_session.active = Some(active);
                return Ok(if more {
                    Preparation::Blocked(Block::MetadataPending)
                } else {
                    blocked.map_or(Preparation::NoChange, Preparation::Blocked)
                });
            }
            if enrollment::contains(&self.db,operation)? || read_receipt(&self.db,operation)?.is_some() || self.db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=? OR request_uuid=?) OR EXISTS(SELECT 1 FROM host_effects WHERE operation_uuid=?)",params![operation.as_bytes().as_slice(),operation.as_bytes().as_slice(),operation.as_bytes().as_slice()],|r|r.get::<_,bool>(0))?{return Err(Error::OperationIdConflict);}
            let key = self.preview_domain_payload(&active.permit, private)?;
            let artifact = loop {
                let captured = if kind == Kind::Rule {
                    owned_rules::publication::fits(&self.db, &snapshots)?
                } else if kind == Kind::Bookmark && snapshots[0].deleted {
                    bookmarks::tombstones::fits(&self.db, &snapshots)?
                } else if kind == Kind::Pin && snapshots[0].deleted {
                    pins::publication::tombstones::fits(&self.db, &snapshots)?
                } else {
                    true
                };
                match if captured {
                    Artifact::prepare(
                        Context {
                            store: token.store,
                            batch: BatchId::from_bytes(*operation.as_bytes()),
                            request: operation,
                            parent: None,
                            security_generation: token.security,
                            enrollment_epoch: active.state.enrollment_epoch,
                        },
                        snapshots.clone(),
                        active.state.birthday.as_deref().ok_or(Error::InvalidData)?,
                        &active.device,
                        key.key(),
                    )
                } else {
                    Err(phi_core::sync::prepared::Error::TooLarge)
                } {
                    Ok(artifact) => break artifact,
                    Err(phi_core::sync::prepared::Error::TooLarge) if snapshots.len() > 1 => {
                        snapshots.truncate(snapshots.len() / 2);
                        active.publication.section_after[section] =
                            snapshots.last().map(|s| s.key.identity.clone());
                    }
                    Err(phi_core::sync::prepared::Error::TooLarge) => {
                        drop(key);
                        active.publication.section_block[section] = Some(Block::Oversized);
                        active.publication.section_after[section] =
                            Some(snapshots[0].key.identity.clone());
                        if kind == Kind::Bookmark {
                            // This family recomputes its queue after every ACK
                            // rather than advancing an identity offset. Defer
                            // the physical proposal too: another operation may
                            // generate a different UUID for the same unsigned row.
                            active
                                .publication
                                .bookmark_attempted
                                .insert(snapshots[0].key.identity.clone());
                            if let Some(local) = &snapshots[0].local_claim {
                                active
                                    .publication
                                    .bookmark_oversized_rows
                                    .insert(local.clone());
                            }
                        }
                        self.sync_session.active = Some(active);
                        return Ok(Preparation::Blocked(Block::MetadataPending));
                    }
                    Err(_) => return Err(Error::InvalidData),
                }
            };
            journal::Journal::new(artifact)
        };
        if kind == Kind::Rule
            && j.artifact.record().entries.len() > 250 - active.publication.rule_published
        {
            active.publication.section_done[section] = true;
            self.sync_session.active = Some(active);
            return Ok(Preparation::NoChange);
        }
        if kind == Kind::Pin
            && j.artifact.record().entries.len()
                > 250usize.saturating_sub(active.publication.pin_published)
        {
            active.publication.section_done[section] = true;
            self.sync_session.active = Some(active);
            return Ok(Preparation::NoChange);
        }
        if kind == Kind::Bookmark
            && j.artifact.record().entries.len()
                > 250usize.saturating_sub(active.publication.bookmark_published)
            && !j.artifact.record().entries.iter().all(|e| {
                e.snapshot.deleted
                    && active
                        .publication
                        .bookmark_deletion_slice
                        .as_ref()
                        .is_some_and(|ids| ids.contains(&e.snapshot.key.identity))
            })
        {
            active.publication.section_done[section] = true;
            self.sync_session.active = Some(active);
            return Ok(Preparation::NoChange);
        }
        let batch = j.artifact.record().context.batch;
        let exists = journal::read(&self.db, batch)?.is_some();
        let mut allowed = true;
        #[cfg(test)]
        let failure = self.failure;
        // Journals, rejections and claims of the commit, which no family shows.
        self.commit_lifecycle_as(
            read::Families::NONE,
            |db| {
                for entry in &j.artifact.record().entries {
                    allowed &= rejections::after_pull(db, entry)?;
                }
                if !allowed {
                    return Ok(());
                }
                for old in &retained {
                    if old.status == journal::Status::Prepared
                        && old.artifact.record().context.parent.is_none()
                    {
                        let id = old.artifact.record().context.batch;
                        journal::withdraw_unsent(db, id, |_| Ok(()))?;
                    }
                }
                if !exists {
                    if kind == Kind::Pin && !j.artifact.record().entries[0].snapshot.deleted {
                        pins::publication::record_claims(db, &j, |_i| {
                            #[cfg(test)]
                            tests::fail(failure, tests::Failure::SyncPinClaim(_i))?;
                            Ok(())
                        })?;
                    }
                    if kind == Kind::Bookmark && !j.artifact.record().entries[0].snapshot.deleted {
                        bookmarks::claims::record(db, &j, |_i| {
                            #[cfg(test)]
                            tests::fail(failure, tests::Failure::SyncBookmarkClaim(_i))?;
                            Ok(())
                        })?;
                    }
                    journal::insert(db, &j, |_i| {
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::SyncPrepared(_i))?;
                        Ok(())
                    })?;
                    if kind == Kind::Rule {
                        owned_rules::publication::record(db, &j)?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::SyncRuleCapture)?;
                    }
                    if kind == Kind::Bookmark && j.artifact.record().entries[0].snapshot.deleted {
                        bookmarks::tombstones::record(db, &j)?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::SyncBookmarkDeleteCapture)?;
                    }
                    if kind == Kind::Pin && j.artifact.record().entries[0].snapshot.deleted {
                        pins::publication::tombstones::record(db, &j)?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::SyncPinDeleteCapture)?;
                    }
                }
                rejections::validate(db)?;
                Ok(())
            },
            |db| {
                if kind == Kind::Bookmark {
                    bookmarks::validate(db)?;
                }
                if kind == Kind::Pin {
                    // Existing unknown requests can settle during a scope
                    // transition. New claims already checked stable context
                    // inside record_claims; validate cursor coherence here.
                    pins::publication::validate_receipt(db)?;
                }
                Ok(())
            },
        )?;
        if !allowed {
            active.publication.section_done[section] = true;
            active.publication.section_block[section] = Some(Block::RepairRequired);
        }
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
}
