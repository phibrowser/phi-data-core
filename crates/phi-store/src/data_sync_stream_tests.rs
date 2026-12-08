use super::*;
use phi_core::sync::{
    invalidation as sse,
    schedule::{Demand, Wake},
};

const READY: &[u8] = b"event: ready\ndata: {}\n\n";
fn open(store: &mut Store<'_, '_>, proof: &DeviceAuthorization, now: u64) -> sync::StreamHandle {
    let stream = store.begin_sync_stream(store.token(), proof, now).unwrap();
    store
        .receive_sync_stream_headers(
            &stream,
            200,
            &[("Content-Type", "text/event-stream")],
            ReceivedAt {
                wall_ms: 0,
                monotonic_ms: now,
            },
        )
        .unwrap();
    stream
}
fn drained(store: &mut Store<'_, '_>, private: &DevicePrivateKey, proof: &DeviceAuthorization) {
    let attempt = store
        .begin_sync_round(store.token(), domain(), proof, private, 0)
        .unwrap();
    let handle = attempt.handle().clone();
    store
        .finish_sync_inventory(
            attempt,
            InventoryResult::Observed(vec![NativeProfile {
                id: LocalProfileId::new("Default".into()).unwrap(),
                name: "Local".into(),
                device_only: false,
            }]),
        )
        .unwrap();
    finish(store, &handle, private, &page(b"drained", false, &[])).unwrap();
    store.end_sync_round(store.token(), &handle, 0).unwrap();
}

#[test]
fn stream_retry_after_does_not_defer_data_polling_and_old_headers_have_no_effect() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drained(&mut store, &private, &proof);
    let stream = store.begin_sync_stream(store.token(), &proof, 1).unwrap();
    assert!(matches!(
        store.receive_sync_stream_headers(
            &stream,
            503,
            &[
                ("Retry-After", "120"),
                ("Date", "Sun, 06 Nov 1994 08:49:37 GMT")
            ],
            ReceivedAt {
                wall_ms: 0,
                monotonic_ms: 2
            }
        ),
        Err(Error::SyncHttp(503))
    ));
    assert_eq!(
        store.sync_stream_wake(store.token(), 2).unwrap(),
        sync::StreamWake::ConnectAt(120_002)
    );
    assert_eq!(store.sync_wake(store.token(), 2).unwrap(), Wake::At(60_000));
    assert_eq!(store.control.state().unwrap().wall_offset, 0);
    assert!(matches!(
        store.begin_sync_stream(store.token(), &proof, 1000),
        Err(Error::SyncSchedule(
            phi_core::sync::schedule::Error::TooEarly(120_002)
        ))
    ));
    // A user request cannot bypass the stream floor, but can pull data now.
    assert_eq!(
        store
            .request_sync(store.token(), 1000, Demand::User)
            .unwrap(),
        Wake::At(1000)
    );
    store
        .request_sync(store.token(), 1000, Demand::Foreground)
        .unwrap();
    assert_eq!(
        store.sync_stream_wake(store.token(), 1000).unwrap(),
        sync::StreamWake::ConnectAt(120_002)
    );
    let a = store
        .begin_sync_round(store.token(), domain(), &proof, &private, 1000)
        .unwrap();
    let round = a.handle().clone();
    store
        .finish_sync_inventory(
            a,
            InventoryResult::Observed(vec![NativeProfile {
                id: LocalProfileId::new("Default".into()).unwrap(),
                name: "Local".into(),
                device_only: false,
            }]),
        )
        .unwrap();
    let pull = store.issue_sync_pull(store.token(), &round).unwrap();
    store.fail_sync_pull(pull).unwrap();
    let current = open(&mut store, &proof, 120_002);
    assert!(matches!(
        store.receive_sync_stream_headers(
            &stream,
            503,
            &[("Retry-After", "99999")],
            ReceivedAt {
                wall_ms: i64::MAX,
                monotonic_ms: u64::MAX
            }
        ),
        Err(Error::StaleSession)
    ));
    store
        .receive_sync_stream_bytes(&current, 120_003, READY)
        .unwrap();
    assert_eq!(
        store.sync_stream_wake(store.token(), 120_003).unwrap(),
        sync::StreamWake::WatchdogAt(165_003)
    );
    store
        .request_sync(store.token(), 120_004, Demand::Foreground)
        .unwrap();
    assert!(matches!(
        store.receive_sync_stream_bytes(&current, 120_004, READY),
        Err(Error::StaleSession)
    ));
    let replacement = open(&mut store, &proof, 120_004);
    store
        .receive_sync_stream_bytes(&replacement, 120_004, READY)
        .unwrap();
}

#[test]
fn watchdog_retires_before_ready_despite_comments_and_discards_partial_frames() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drained(&mut store, &private, &proof);
    let old = open(&mut store, &proof, 0);
    for now in [10_000, 20_000, 30_000, 44_000] {
        store
            .receive_sync_stream_bytes(&old, now, b": heartbeat\n")
            .unwrap();
    }
    store
        .receive_sync_stream_bytes(&old, 44_999, b"event: ready\ndata: {")
        .unwrap();
    // The ordinary data timer also checks the connection watchdog.
    assert_eq!(
        store.sync_wake(store.token(), 45_000).unwrap(),
        Wake::At(60_000)
    );
    assert!(matches!(
        store.receive_sync_stream_bytes(&old, 45_001, b"}\n\n"),
        Err(Error::StaleSession)
    ));
    let sync::StreamWake::ConnectAt(next) = store.sync_stream_wake(store.token(), 45_001).unwrap()
    else {
        panic!()
    };
    assert!((46_600..=47_000).contains(&next));
    let new = open(&mut store, &proof, next);
    store
        .receive_sync_stream_bytes(&new, next, b"}\n\n")
        .unwrap();
    assert_eq!(
        store.sync_wake(store.token(), next).unwrap(),
        Wake::At(60_000)
    );
    assert_eq!(
        store.take_sync_invalidations(store.token(), next).unwrap(),
        None
    );
    store.receive_sync_stream_bytes(&new, next, READY).unwrap();
    assert_eq!(
        store.sync_wake(store.token(), next).unwrap(),
        Wake::At(next + 250)
    );
    // Empty callbacks do not postpone the healthy-stream deadline.
    store
        .receive_sync_stream_bytes(&new, next + 40_000, b"")
        .unwrap();
    assert!(matches!(
        store.receive_sync_stream_bytes(&new, next + 45_000, b":late\n"),
        Err(Error::StaleSession)
    ));
}

#[test]
fn malformed_chunks_cannot_deliver_prefix_health_hints_or_modify_durable_data() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drained(&mut store, &private, &proof);
    let before = store.sync_state(store.token()).unwrap();
    let stream = open(&mut store, &proof, 1);
    assert!(matches!(
        store.receive_sync_stream_bytes(
            &stream,
            2,
            b"event: ready\ndata: {}\n\nevent: ready\ndata: []\n\n"
        ),
        Err(Error::SyncStream(sse::Error::MalformedEvent))
    ));
    assert_eq!(store.sync_wake(store.token(), 2).unwrap(), Wake::At(60_000));
    assert_eq!(
        store.take_sync_invalidations(store.token(), 1000).unwrap(),
        None
    );
    assert_eq!(store.sync_state(store.token()).unwrap(), before);
    assert!(matches!(
        store.receive_sync_stream_bytes(&stream, 1000, READY),
        Err(Error::StaleSession)
    ));
    let stream = open(&mut store, &proof, 2002);
    let payload = b"event: invalidate\ndata: {\"namespace\":\"chromium:phi\",\"data_types\":[2000],\"source_client_id\":\"peer\"}\n\n";
    assert!(matches!(
        store.receive_sync_stream_bytes(&stream, 2002, payload),
        Err(Error::SyncStream(sse::Error::MalformedEvent))
    ));
    assert_eq!(store.sync_state(store.token()).unwrap(), before);
}

#[test]
fn routing_hints_coalesce_with_bounded_overflow_and_retirement_clears_pending_delivery() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (_private, proof) = paired(&mut store);
    let stream = open(&mut store, &proof, 0);
    store.receive_sync_stream_bytes(&stream, 1, READY).unwrap();
    assert_eq!(
        store.take_sync_invalidations(store.token(), 250).unwrap(),
        None
    );
    assert_eq!(
        store.take_sync_invalidations(store.token(), 251).unwrap(),
        Some(sse::Demand::CatchUp)
    );
    for (now, types, peer) in [(1000, "[2,1]", "a"), (1200, "[3,2]", "b")] {
        let bytes = format!(
            "event: invalidate\ndata: {{\"namespace\":\"chromium:5f0e0d1c-0000-4000-8000-00000000000a\",\"data_types\":{types},\"source_client_id\":\"{peer}\"}}\n\n"
        );
        store
            .receive_sync_stream_bytes(&stream, now, bytes.as_bytes())
            .unwrap();
    }
    let Some(sse::Demand::Changes(hints)) =
        store.take_sync_invalidations(store.token(), 1250).unwrap()
    else {
        panic!()
    };
    assert_eq!(hints.len(), 1);
    assert_eq!(
        hints[0].profile(),
        Some("5f0e0d1c-0000-4000-8000-00000000000a")
    );
    assert_eq!(hints[0].data_types, vec![1, 2, 3]);
    assert!(hints[0].source_client_id.is_empty());
    for index in 0..129 {
        let bytes = format!(
            "event: invalidate\ndata: {{\"namespace\":\"chromium:p{index}\",\"data_types\":[1],\"source_client_id\":\"a\"}}\n\n"
        );
        store
            .receive_sync_stream_bytes(&stream, 2000, bytes.as_bytes())
            .unwrap();
    }
    assert_eq!(
        store.take_sync_invalidations(store.token(), 2250).unwrap(),
        Some(sse::Demand::CatchUp)
    );
    store
        .receive_sync_stream_bytes(&stream, 3000, READY)
        .unwrap();
    store.retire_device_authorization().unwrap();
    assert_eq!(
        store.take_sync_invalidations(store.token(), 3250).unwrap(),
        None
    );
    assert!(matches!(
        store.receive_sync_stream_bytes(&stream, 3250, READY),
        Err(Error::StaleSession)
    ));
}

/// The service's account purge sends one ordinary hint per namespace with an
/// empty `source_client_id`, in one burst; it reaches the pending queue as
/// per-namespace changes and changes no durable data.
#[test]
fn account_purge_burst_with_empty_source_is_taken_as_ordinary_changes() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (_private, proof) = paired(&mut store);
    let stream = open(&mut store, &proof, 0);
    store.receive_sync_stream_bytes(&stream, 1, READY).unwrap();
    assert_eq!(
        store.take_sync_invalidations(store.token(), 251).unwrap(),
        Some(sse::Demand::CatchUp)
    );
    let before = store.sync_state(store.token()).unwrap();
    let scan = f.scan();
    let burst = b"event: invalidate\ndata: {\"namespace\":\"chromium:phi\",\"data_types\":[2000,2001],\"source_client_id\":\"\"}\n\nevent: invalidate\ndata: {\"namespace\":\"chromium:5f0e0d1c-0000-4000-8000-00000000000a\",\"data_types\":[1],\"source_client_id\":\"\"}\n\n";
    store
        .receive_sync_stream_bytes(&stream, 1000, burst)
        .unwrap();
    let Some(sse::Demand::Changes(hints)) =
        store.take_sync_invalidations(store.token(), 1250).unwrap()
    else {
        panic!()
    };
    assert_eq!(hints.len(), 2);
    assert_eq!(
        hints[0].profile(),
        Some("5f0e0d1c-0000-4000-8000-00000000000a")
    );
    assert_eq!(hints[0].data_types, vec![1]);
    // The Phi data namespace names no Profile.
    assert_eq!(hints[1].namespace, "chromium:phi");
    assert_eq!(hints[1].profile(), None);
    assert_eq!(hints[1].data_types, vec![2000, 2001]);
    assert!(hints.iter().all(|h| h.source_client_id.is_empty()));
    assert_eq!(
        store.take_sync_invalidations(store.token(), 1500).unwrap(),
        None
    );
    assert_eq!(store.sync_state(store.token()).unwrap(), before);
    assert_eq!(f.scan(), scan);
}

#[test]
fn time_regression_cannot_retire_the_current_stream_and_headers_are_required_once() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (_private, proof) = paired(&mut store);
    let stream = open(&mut store, &proof, 100);
    assert!(matches!(
        store.receive_sync_stream_bytes(&stream, 99, READY),
        Err(Error::SyncSchedule(
            phi_core::sync::schedule::Error::TimeRegressed
        ))
    ));
    store
        .receive_sync_stream_bytes(&stream, 100, READY)
        .unwrap();
    assert!(matches!(
        store.receive_sync_stream_headers(
            &stream,
            200,
            &[("Content-Type", "text/event-stream")],
            ReceivedAt {
                wall_ms: 0,
                monotonic_ms: 101
            }
        ),
        Err(Error::SyncStream(sse::Error::WrongPhase))
    ));
    assert!(matches!(
        store.receive_sync_stream_bytes(&stream, 101, READY),
        Err(Error::StaleSession)
    ));
    let stream = store
        .begin_sync_stream(store.token(), &proof, 1101)
        .unwrap();
    assert!(matches!(
        store.receive_sync_stream_bytes(&stream, 1101, READY),
        Err(Error::SyncStream(sse::Error::WrongPhase))
    ));
}

/// The end of the routing window is readable without a take, changes
/// nothing, and follows the window that the take keeps: from the first hint,
/// not moved by later ones, set by a user's or the foreground's request for
/// sync, and cleared by the take and by retirement.
#[test]
fn the_end_of_the_routing_window_is_read_without_changing_it() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (_private, proof) = paired(&mut store);
    assert_eq!(store.sync_invalidations_due(store.token()).unwrap(), None);
    let stream = open(&mut store, &proof, 0);
    // Heartbeats begin no window.
    store
        .receive_sync_stream_bytes(&stream, 1, b": heartbeat\n\n")
        .unwrap();
    assert_eq!(store.sync_invalidations_due(store.token()).unwrap(), None);
    store.receive_sync_stream_bytes(&stream, 10, READY).unwrap();
    let hint = b"event: invalidate\ndata: {\"namespace\":\"chromium:5f0e0d1c-0000-4000-8000-00000000000a\",\"data_types\":[1],\"source_client_id\":\"a\"}\n\n";
    store.receive_sync_stream_bytes(&stream, 200, hint).unwrap();
    // Reading it twice, and a take before it, leave it as it is.
    for _ in 0..2 {
        assert_eq!(
            store.sync_invalidations_due(store.token()).unwrap(),
            Some(260)
        );
    }
    assert_eq!(
        store.take_sync_invalidations(store.token(), 259).unwrap(),
        None
    );
    assert_eq!(
        store.sync_invalidations_due(store.token()).unwrap(),
        Some(260)
    );
    assert_eq!(
        store.take_sync_invalidations(store.token(), 260).unwrap(),
        Some(sse::Demand::CatchUp)
    );
    assert_eq!(store.sync_invalidations_due(store.token()).unwrap(), None);
    // A user's request begins one.
    store
        .request_sync(store.token(), 400, Demand::User)
        .unwrap();
    assert_eq!(
        store.sync_invalidations_due(store.token()).unwrap(),
        Some(650)
    );
    store.retire_device_authorization().unwrap();
    assert_eq!(store.sync_invalidations_due(store.token()).unwrap(), None);
}

/// The corrected wall time is the local time without a measurement and
/// within the correction threshold, follows the measured service clock
/// beyond it, and reading it changes nothing.
#[test]
fn the_corrected_wall_time_follows_the_last_measurement_and_changes_nothing() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let store = Store::open(&mut control, &f.path).unwrap();
    let local = 1_800_000_000_000;
    assert_eq!(
        store.corrected_wall_ms(store.token(), local).unwrap(),
        local
    );
    // Within five minutes the service's clock is not taken.
    store
        .control
        .set_measurement(local + 300_000, local)
        .unwrap();
    assert_eq!(
        store.corrected_wall_ms(store.token(), local).unwrap(),
        local
    );
    // A local clock a year ahead of the service.
    let year = 365 * 24 * 60 * 60 * 1000;
    store.control.set_measurement(local, local + year).unwrap();
    let before = (
        store.control.state().unwrap(),
        store.revision(store.token()).unwrap(),
    );
    for _ in 0..2 {
        assert_eq!(
            store
                .corrected_wall_ms(store.token(), local + year)
                .unwrap(),
            local
        );
    }
    assert_eq!(
        (
            store.control.state().unwrap(),
            store.revision(store.token()).unwrap()
        ),
        before
    );
}
