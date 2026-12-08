//! The account's invalidation stream, a lane beside the rounds: it never
//! blocks a round or a pass of the Profile maintenance. While the startup is
//! `Ready`, the driver has the host open the stream
//! (`OpenInvalidationStream`), hands its head, its bytes and its end to the
//! Store, and tells the host to close it (`StreamClosed`) when the Store gave
//! it up or the startup leaves `Ready`.
//!
//! The Store and `phi_core::sync::invalidation` own every rule: when a stream
//! may open (`begin_sync_stream`, after the backoff and a server's cooldown),
//! when a silent stream is given up (`sync_stream_wake`, the 45-second
//! watchdog, which also gives up an open that the host never answers), what
//! the head and the bytes mean, and how a hint becomes demand for a round
//! within the Store's window. A healthy stream moves the Store's poll to its
//! long interval. The driver asks the Store's scheduler anew after each step
//! that can change the time of the next round. The routing of hints to
//! Chromium (`take_sync_invalidations`) is the module beside this one
//! (`invalidation_routing.rs`).
//!
//! The stream uses the device authorization of the pass that reached
//! `Ready`, as the rounds do: a new pass of the startup ends it, and a token
//! that the service refuses on its open asks the startup for a new pass, as a
//! 401 on a round does.
use super::Session;
use crate::{Effect, EffectToken, StreamDelivery, StreamHead};
use phi_core::{
    ids::StoreId,
    sync::{http as transport, schedule},
};
use phi_store::data::{
    self,
    sync::{ReceivedAt, StreamHandle, StreamWake},
};

/// The stream that the Store began and the effect that opens it.
pub(super) struct Open {
    handle: StreamHandle,
    serial: u64,
    /// The host answered with the head, and the Store took it.
    opened: bool,
}

/// What the lane keeps between two steps.
#[derive(Default)]
pub(super) struct Lane {
    open: Option<Open>,
    /// When the Store wants to be asked again: its watchdog, or the time at
    /// which a new stream may open.
    wake_at: Option<u64>,
}
impl Lane {
    pub(super) fn wake(&self) -> Option<u64> {
        self.wake_at
    }
}

impl Session<'_, '_, '_> {
    fn lane(&mut self) -> Option<&mut Lane> {
        self.unlock.active.as_mut().map(|active| &mut active.stream)
    }

    /// Opens the stream when the Store allows it and none is open. It is
    /// asked whenever the startup rests at `Ready`.
    pub(super) fn stream_pump(&mut self) {
        let Some(authorization) = self.round_authorization() else {
            return;
        };
        let Some(lane) = self.lane() else {
            return;
        };
        if lane.open.is_some() || lane.wake_at.is_some() {
            return;
        }
        let now = self.now();
        let handle = match self
            .store
            .begin_sync_stream(self.token, &authorization, now)
        {
            Ok(handle) => handle,
            Err(error) => {
                // Too early: the Store names the time. Anything else waits
                // for the Store's own poll interval.
                let at = match error {
                    data::Error::SyncSchedule(schedule::Error::TooEarly(at)) => at,
                    _ => now.saturating_add(schedule::FALLBACK_POLL_MS),
                };
                if let Some(lane) = self.lane() {
                    lane.wake_at = Some(at.max(now.saturating_add(1)));
                }
                return;
            }
        };
        // No request can name a device whose ID the service refuses: the
        // stream ends as one that got no answer.
        let Some(path) = transport::invalidation_stream(handle.path(), handle.device_id()) else {
            let _ = self.store.disconnect_sync_stream(&handle, now);
            self.stream_wake_from_store(now);
            return;
        };
        let serial = self.mount.request(Effect::OpenInvalidationStream { path });
        if let Some(active) = &mut self.unlock.active {
            active.flights.insert(serial, super::Flight::StreamOpen);
        }
        if let Some(lane) = self.lane() {
            lane.open = Some(Open {
                handle,
                serial,
                opened: false,
            });
        }
        self.stream_wake_from_store(now);
    }

    /// Keeps the time at which the Store wants to be asked again. A stream
    /// that the Store gave up meanwhile is closed on the host.
    fn stream_wake_from_store(&mut self, now: u64) {
        let wake = self.store.sync_stream_wake(self.token, now);
        match wake {
            Ok(StreamWake::WatchdogAt(at)) => {
                if let Some(lane) = self.lane() {
                    lane.wake_at = Some(at);
                }
            }
            Ok(StreamWake::ConnectAt(at)) => {
                // The Store holds no stream: one that the lane still keeps
                // was given up (the watchdog, or the app came to the
                // foreground), and the host closes it.
                self.close_stream_on_host();
                if let Some(lane) = self.lane() {
                    lane.wake_at = (at > now).then_some(at);
                }
            }
            Err(_) => {
                if let Some(lane) = self.lane() {
                    lane.wake_at = Some(now.saturating_add(schedule::FALLBACK_POLL_MS));
                }
            }
        }
    }

    /// Tells the host to close the stream that the lane keeps, and forgets
    /// it. The Store's scheduler is asked anew: the stream's health sets the
    /// interval of its poll.
    fn close_stream_on_host(&mut self) {
        let Some(open) = self.lane().and_then(|lane| lane.open.take()) else {
            return;
        };
        if let Some(active) = &mut self.unlock.active {
            active.flights.remove(&open.serial);
        }
        self.mount.close_stream(open.serial);
        self.ask_schedule_anew();
    }

    /// A timer of the lane is due. Returns whether it did anything.
    pub(super) fn stream_tick(&mut self, now: u64) -> bool {
        let Some(lane) = self.lane() else {
            return false;
        };
        if lane.wake_at.take_if(|at| now >= *at).is_none() {
            return false;
        }
        self.stream_wake_from_store(now);
        // A new stream opens as soon as the Store allows it, also while a
        // round runs.
        self.stream_pump();
        true
    }

    /// The Store may have given up its stream without a step of the lane:
    /// the app came to the foreground. The lane follows at once.
    pub(super) fn stream_check(&mut self) {
        let now = self.now();
        if self.lane().is_some_and(|lane| lane.open.is_some()) {
            self.stream_wake_from_store(now);
            self.stream_pump();
        }
    }

    /// The host answered the open of the stream with its head, or with
    /// nothing.
    pub(super) fn stream_opened(&mut self, head: Option<StreamHead>, received_ms: i64) {
        let now = self.now();
        let Some(handle) = self
            .lane()
            .and_then(|lane| lane.open.as_ref())
            .map(|open| open.handle.clone())
        else {
            return;
        };
        let Some(head) = head else {
            // Nothing came back: no connection is open on the host.
            let _ = self.store.disconnect_sync_stream(&handle, now);
            if let Some(lane) = self.lane() {
                lane.open = None;
            }
            self.ask_schedule_anew();
            return self.stream_wake_from_store(now);
        };
        let headers: Vec<transport::Header<'_>> = head
            .content_type
            .iter()
            .map(|value| (crate::CONTENT_TYPE, value.as_str()))
            .chain(head.date.iter().map(|value| (crate::DATE, value.as_str())))
            .chain(
                head.retry_after
                    .iter()
                    .map(|value| (crate::RETRY_AFTER, value.as_str())),
            )
            .collect();
        let taken = self.store.receive_sync_stream_headers(
            &handle,
            head.status,
            &headers,
            ReceivedAt {
                wall_ms: received_ms,
                monotonic_ms: now,
            },
        );
        match taken {
            Ok(()) => {
                if let Some(open) = self.lane().and_then(|lane| lane.open.as_mut()) {
                    open.opened = true;
                }
            }
            Err(_) => {
                // The Store ended the stream: a status other than 200, a
                // content type of another kind, or a server's cooldown.
                self.close_stream_on_host();
                if head.status == 401 {
                    self.reauthenticate();
                }
            }
        }
        self.stream_wake_from_store(now);
    }

    /// Whether `stream` is the stream that the lane keeps, with its head
    /// taken.
    fn current_stream(&mut self, store: StoreId, stream: EffectToken) -> Option<StreamHandle> {
        if store != self.token.store() || stream != self.mount.effect_token(stream.serial) {
            return None;
        }
        let open = self.lane()?.open.as_ref()?;
        (open.serial == stream.serial && open.opened).then(|| open.handle.clone())
    }

    /// Bytes of the body of a stream.
    pub(in super::super) fn stream_bytes(
        &mut self,
        store: StoreId,
        stream: EffectToken,
        data: &[u8],
    ) -> StreamDelivery {
        let Some(handle) = self.current_stream(store, stream) else {
            return StreamDelivery::NotCurrent;
        };
        let now = self.now();
        if self
            .store
            .receive_sync_stream_bytes(&handle, now, data)
            .is_err()
        {
            // The Store could not read them and ended the stream.
            self.close_stream_on_host();
        }
        // An account event, or a new connection: the host looks for a
        // request to start over, where it offers the feature.
        if self
            .store
            .take_sync_account_notice(self.token)
            .unwrap_or(false)
            && self.start_over
        {
            self.mount.start_over_notice();
        }
        // A hint raised demand, or the stream's health changed the poll: the
        // round starts in the Store's window. The hints for Chromium are
        // taken after the same window.
        self.ask_schedule_anew();
        self.stream_wake_from_store(now);
        self.pump_unlock();
        StreamDelivery::Taken
    }

    /// The body of a stream ended on the host.
    pub(in super::super) fn stream_ended(
        &mut self,
        store: StoreId,
        stream: EffectToken,
    ) -> StreamDelivery {
        let Some(handle) = self.current_stream(store, stream) else {
            return StreamDelivery::NotCurrent;
        };
        let now = self.now();
        let _ = self.store.disconnect_sync_stream(&handle, now);
        if let Some(lane) = self.lane() {
            lane.open = None;
        }
        self.ask_schedule_anew();
        self.stream_wake_from_store(now);
        self.pump_unlock();
        StreamDelivery::Taken
    }

    /// The mount closes: its stream ends with it, and the host closes the
    /// connection when it learns that the mount closed. Nothing is said.
    pub(in super::super) fn forget_stream(&mut self) {
        if let Some(lane) = self.lane() {
            lane.open = None;
            lane.wake_at = None;
        }
        self.end_routing();
    }

    /// The startup left `Ready` or ended: the stream ends with the
    /// authorization of its pass, and the host closes it.
    pub(super) fn end_stream(&mut self) {
        let now = self.now();
        if let Some(handle) = self
            .lane()
            .and_then(|lane| lane.open.as_ref())
            .map(|open| open.handle.clone())
        {
            let _ = self.store.disconnect_sync_stream(&handle, now);
        }
        self.close_stream_on_host();
        if let Some(lane) = self.lane() {
            lane.wake_at = None;
        }
        self.end_routing();
    }
}
