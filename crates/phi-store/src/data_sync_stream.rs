use super::*;
use phi_core::sync::{http, invalidation as sse};

#[derive(Clone, Debug)]
pub struct StreamHandle {
    mount: MountToken,
    id: Arc<()>,
    device: String,
}
impl StreamHandle {
    pub fn path(&self) -> &'static str {
        "/sync/invalidations"
    }
    pub fn device_id(&self) -> &str {
        &self.device
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamWake {
    ConnectAt(u64),
    WatchdogAt(u64),
}
pub(super) struct Active {
    handle: StreamHandle,
    proof: registration::DeviceAuthorization,
    pub(super) connection: sse::Connection,
}
impl Session {
    pub(super) fn stream_ended(
        &mut self,
        now: u64,
        healthy: bool,
        retry: Option<u64>,
    ) -> Result<(), Error> {
        // Remove the nonce before the host can cancel or deliver another callback.
        self.stream = None;
        self.reconnect.disconnected(now, healthy, retry);
        self.scheduler
            .health(now, false)
            .map_err(Error::SyncSchedule)?;
        Ok(())
    }
}
impl Store<'_, '_> {
    fn current_sync_stream(&self, handle: &StreamHandle) -> Result<(), Error> {
        self.ready(handle.mount)?;
        let active = self
            .sync_session
            .stream
            .as_ref()
            .ok_or(Error::StaleSession)?;
        if !Arc::ptr_eq(&active.handle.id, &handle.id) {
            return Err(Error::StaleSession);
        }
        self.validate_device_authorization(handle.mount, &active.proof)
    }
    /// Re-read the transport token for each issued attempt. The device ID is
    /// bound to current registration proof; cookies/redirects are not permitted.
    pub fn begin_sync_stream(
        &mut self,
        token: MountToken,
        proof: &registration::DeviceAuthorization,
        now: u64,
    ) -> Result<StreamHandle, Error> {
        self.a23_dispatch_guard()?;
        self.validate_device_authorization(token, proof)?;
        self.require_sync_available()?;
        let state = read_state(&self.db)?.ok_or(Error::RecoveryRequired)?;
        if self.sync_session.pending_reset
            || state.reconfiguration_required
            || state.enrollment_token.is_none()
        {
            return Err(Error::RecoveryRequired);
        }
        let device = self.authorized_device_id(token, proof)?;
        self.sync_stream_wake(token, now)?;
        if self.sync_session.stream.is_some() {
            return Err(Error::Busy);
        }
        let deadline = self.sync_session.reconnect.deadline();
        if now < deadline {
            return Err(Error::SyncSchedule(schedule::Error::TooEarly(deadline)));
        }
        let handle = StreamHandle {
            mount: token,
            id: Arc::new(()),
            device,
        };
        self.sync_session.stream = Some(Active {
            handle: handle.clone(),
            proof: proof.clone(),
            connection: sse::Connection::new(now),
        });
        Ok(handle)
    }
    /// Timer callbacks remain necessary while a stream is open. Expiry retires
    /// the attempt even if the transport has not acknowledged cancellation.
    pub fn sync_stream_wake(&mut self, token: MountToken, now: u64) -> Result<StreamWake, Error> {
        self.ready(token)?;
        self.sync_session.settle(now)?;
        self.sync_session
            .scheduler
            .wake(now)
            .map_err(Error::SyncSchedule)?;
        if let Some(active) = self.sync_session.stream.as_ref() {
            if now < active.connection.deadline() {
                return Ok(StreamWake::WatchdogAt(active.connection.deadline()));
            }
            let healthy = active.connection.healthy();
            self.sync_session.stream_ended(now, healthy, None)?;
        }
        Ok(StreamWake::ConnectAt(
            self.sync_session.reconnect.deadline().max(now),
        ))
    }
    pub fn receive_sync_stream_headers(
        &mut self,
        handle: &StreamHandle,
        status: u16,
        headers: &[http::Header<'_>],
        received: http::ReceivedAt,
    ) -> Result<(), Error> {
        self.current_sync_stream(handle)?;
        let now = received.monotonic_ms;
        self.sync_stream_wake(handle.mount, now)?;
        self.current_sync_stream(handle)?;
        let mut active = self.sync_session.stream.take().ok_or(Error::StaleSession)?;
        let result = (|| {
            let observation = http::inspect(headers, received, self.control.state()?.wall_offset)
                .map_err(|_| Error::InvalidData)?;
            if matches!(status, 429 | 503) {
                self.sync_session.stream_ended(
                    now,
                    active.connection.healthy(),
                    Some(observation.retry_after_ms.unwrap_or(5000).max(5000)),
                )?;
                return Err(Error::SyncHttp(status));
            }
            active
                .connection
                .open(status, headers)
                .map_err(Error::SyncStream)
        })();
        if result.is_ok() {
            self.sync_session.stream = Some(active);
        } else if !matches!(result, Err(Error::SyncHttp(429 | 503))) {
            // Header/storage failure must also close the consumed attempt.
            let floor = matches!(status, 429 | 503).then_some(5000);
            self.sync_session
                .stream_ended(now, active.connection.healthy(), floor)?;
        }
        result
    }
    /// Bytes belong to exactly one current, authenticated stream. A native host
    /// cannot assert Ready or directly modify the healthy polling interval.
    pub fn receive_sync_stream_bytes(
        &mut self,
        handle: &StreamHandle,
        now: u64,
        bytes: &[u8],
    ) -> Result<schedule::Wake, Error> {
        self.current_sync_stream(handle)?;
        self.sync_stream_wake(handle.mount, now)?;
        self.current_sync_stream(handle)?;
        let mut active = self.sync_session.stream.take().ok_or(Error::StaleSession)?;
        let events = match active.connection.feed(now, bytes) {
            Ok(events) => events,
            Err(error) => {
                self.sync_session
                    .stream_ended(now, active.connection.healthy(), None)?;
                return Err(Error::SyncStream(error));
            }
        };
        for event in events {
            match event {
                sse::Event::Heartbeat => continue,
                // A notice about the account, apart from the data: no round.
                sse::Event::Account(_) => {
                    self.sync_session.account_notice = true;
                    continue;
                }
                sse::Event::Ready => {
                    self.sync_session.account_notice = true;
                    self.sync_session.invalidations.catch_up();
                }
                sse::Event::Invalidate(hint) => self.sync_session.invalidations.insert(hint),
            }
            self.sync_session
                .invalidations_at
                .get_or_insert(now.saturating_add(schedule::COALESCE_MS));
            // All namespace hints can request account discovery. Profile-local
            // Chromium work also receives the bounded, coalesced routing batch.
            self.sync_session
                .scheduler
                .demand(now, schedule::Demand::Invalidation)
                .map_err(Error::SyncSchedule)?;
        }
        let healthy = active.connection.healthy();
        self.sync_session.stream = Some(active);
        self.sync_session
            .scheduler
            .health(now, healthy)
            .map_err(Error::SyncSchedule)
    }
    pub fn disconnect_sync_stream(
        &mut self,
        handle: &StreamHandle,
        now: u64,
    ) -> Result<StreamWake, Error> {
        self.current_sync_stream(handle)?;
        self.sync_session
            .scheduler
            .wake(now)
            .map_err(Error::SyncSchedule)?;
        let healthy = self
            .sync_session
            .stream
            .as_ref()
            .is_some_and(|a| a.connection.healthy());
        self.sync_session.stream_ended(now, healthy, None)?;
        self.sync_stream_wake(handle.mount, now)
    }
    /// Read only: when the fixed window of the routing hints that wait ends,
    /// from which `take_sync_invalidations` hands them out; `None` when no
    /// window runs. Lets a driver wake for the take without copying the rule
    /// of the window, also for a catch-up that the Store asked for itself.
    pub fn sync_invalidations_due(&self, token: MountToken) -> Result<Option<u64>, Error> {
        self.ready(token)?;
        Ok(self.sync_session.invalidations_at)
    }
    /// Routing metadata for the retained Chromium engine, never a data-core
    /// publication permit. The fixed first-hint window bounds notification rate.
    pub fn take_sync_invalidations(
        &mut self,
        token: MountToken,
        now: u64,
    ) -> Result<Option<sse::Demand>, Error> {
        self.ready(token)?;
        self.sync_session.settle(now)?;
        self.sync_session
            .scheduler
            .wake(now)
            .map_err(Error::SyncSchedule)?;
        if self
            .sync_session
            .invalidations_at
            .is_none_or(|deadline| now < deadline)
        {
            return Ok(None);
        }
        self.sync_session.invalidations_at = None;
        Ok(self.sync_session.invalidations.take())
    }
}
