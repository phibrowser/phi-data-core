use super::*;

impl Session {
    pub(super) fn settle(&mut self, now: u64) -> Result<(), Error> {
        // Validate time before expiring an otherwise current connection.
        self.scheduler.wake(now).map_err(Error::SyncSchedule)?;
        if let Some(active) = &self.stream
            && now >= active.connection.deadline()
        {
            let healthy = active.connection.healthy();
            self.stream_ended(now, healthy, None)?;
        }
        // `take_sync` consumes the active owner before fallible work. If it was
        // not restored, only an explicitly recorded page budget may continue
        // automatically. Storage/auth/transport errors are never budget cuts.
        if self.active.is_none() && self.scheduler.running() {
            let result = self.completion.unwrap_or(schedule::Completion::Failed);
            self.scheduler
                .complete(now, result)
                .map_err(Error::SyncSchedule)?;
            self.completion = None;
        }
        if self.stream.is_none() {
            self.scheduler
                .health(now, false)
                .map_err(Error::SyncSchedule)?;
        }
        Ok(())
    }
}

impl Store<'_, '_> {
    pub fn request_sync(
        &mut self,
        token: MountToken,
        monotonic_ms: u64,
        demand: schedule::Demand,
    ) -> Result<schedule::Wake, Error> {
        self.ready(token)?;
        self.sync_session.settle(monotonic_ms)?;
        if demand == schedule::Demand::Foreground {
            self.sync_session.stream = None;
            self.sync_session.reconnect.foreground();
            self.sync_session
                .scheduler
                .health(monotonic_ms, false)
                .map_err(Error::SyncSchedule)?;
        }
        if matches!(
            demand,
            schedule::Demand::User | schedule::Demand::Foreground
        ) {
            self.sync_session.invalidations.catch_up();
            self.sync_session
                .invalidations_at
                .get_or_insert(monotonic_ms.saturating_add(schedule::COALESCE_MS));
        }
        self.sync_session
            .scheduler
            .demand(monotonic_ms, demand)
            .map_err(Error::SyncSchedule)
    }
    /// Makes the next round due now, as the user's demand does for the
    /// scheduler, and nothing else: no catch-up for Chromium is armed and the
    /// stream is left alone. A driver asks for it when a round's boundary
    /// followed the native Profiles and the round was not admitted
    /// (`data_profile_reconcile.rs`). A time that the service asked for still
    /// holds the round back.
    pub fn request_sync_round_now(
        &mut self,
        token: MountToken,
        monotonic_ms: u64,
    ) -> Result<schedule::Wake, Error> {
        self.ready(token)?;
        self.sync_session.settle(monotonic_ms)?;
        self.sync_session
            .scheduler
            .demand(monotonic_ms, schedule::Demand::User)
            .map_err(Error::SyncSchedule)
    }
    /// Timer callbacks ask for the next deadline; they cannot manufacture a
    /// successful drain or a page-budget continuation.
    pub fn sync_wake(
        &mut self,
        token: MountToken,
        monotonic_ms: u64,
    ) -> Result<schedule::Wake, Error> {
        self.ready(token)?;
        self.sync_session.settle(monotonic_ms)?;
        self.sync_session
            .scheduler
            .wake(monotonic_ms)
            .map_err(Error::SyncSchedule)
    }
}
