//! The invalidation stream through the runtime, with the synthetic host of
//! the round witnesses: it answers the open of the stream, hands its body to
//! the core in chunks, ends it or stays silent, and the service model holds
//! the account. The worker's clock is moved by the test.
use super::*;
use crate::{StreamDelivery, StreamHead};

#[path = "invalidation_routing_tests.rs"]
mod routing;

/// The events of the pinned protocol that the witnesses send.
const READY: &[u8] = b"event: ready\ndata: {}\n\n";
const HEARTBEAT: &[u8] = b": heartbeat\n\n";
/// The poll of a healthy stream, the watchdog of a connection, and the
/// least time that a server's 429 or 503 holds a new stream back.
const HEALTHY_POLL_MS: u64 = 300_000;
const WATCHDOG_MS: u64 = 45_000;
const STREAM_FLOOR_MS: u64 = 5_000;

/// A hint of another device (or of this one, `source`) for the Phi data.
fn hint(source: &str) -> Vec<u8> {
    format!(
        "event: invalidate\ndata: {{\"namespace\":\"chromium:phi\",\"data_types\":[2000],\"source_client_id\":\"{source}\"}}\n\n"
    )
    .into_bytes()
}

impl Host {
    /// The stream that the core asked the host to open since the last look:
    /// its token, after checking its path against the Store's path and
    /// this device's ID.
    fn opened(&mut self) -> EffectToken {
        let opened: Vec<EffectToken> = self
            .stream_told()
            .into_iter()
            .map(|event| match event {
                StreamEvent::Opened(token, path) => {
                    assert_eq!(
                        path,
                        format!(
                            "/sync/invalidations?client_id={}",
                            self.enrolled.0.device_id()
                        )
                    );
                    token
                }
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(opened.len(), 1, "{opened:?}");
        opened[0]
    }

    /// What the stream asked of the host since the last look. The worker
    /// can look at its timers after the work that wakes it: what they start
    /// arrives within the wait. Other events are kept for the next reader.
    fn stream_told(&mut self) -> Vec<StreamEvent> {
        self.nudge();
        while let Some(event) = polled(&self.runtime, self.handle, Duration::from_millis(200)) {
            match event {
                Event::Sync(status) => self.statuses.push(status),
                other => self.held.push_back(other),
            }
        }
        stream_events()
    }

    /// Answers the open of a stream with the head of an answer.
    fn head(&self, token: EffectToken, status: u16, content_type: &str, retry_after: &[&str]) {
        self.runtime
            .complete_effect(
                self.handle,
                token,
                EffectResult::StreamOpened(Some(StreamHead {
                    status,
                    content_type: vec![content_type.into()],
                    date: Vec::new(),
                    retry_after: retry_after.iter().map(|value| (*value).into()).collect(),
                })),
            )
            .unwrap();
    }

    /// Opens the stream that the core asked for, as the service does: the
    /// head of an event stream, and the event `ready`.
    fn streams(&mut self) -> EffectToken {
        let token = self.opened();
        self.head(token, 200, "text/event-stream", &[]);
        assert_eq!(self.feed(token, READY), StreamDelivery::Taken);
        token
    }

    /// Hands bytes of a stream to the core and takes its answer. What
    /// arrives before the answer is kept for the next reader.
    fn feed(&mut self, stream: EffectToken, data: &[u8]) -> StreamDelivery {
        self.deliver(Work::StreamBytes {
            store: self.store,
            stream,
            data: data.to_vec(),
        })
    }

    fn deliver(&mut self, work: Work) -> StreamDelivery {
        let ticket = self.runtime.submit(self.handle, work).unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Stream(delivery),
                } if answered == ticket => return delivery,
                Event::Sync(status) => self.statuses.push(status),
                other => self.held.push_back(other),
            }
        }
    }

    /// The round that a stream's demand starts after the Store's window: it
    /// pulls and has nothing to publish.
    fn round_after_the_window(&mut self) -> Vec<String> {
        self.advance(COALESCE_MS - 1);
        self.quiet();
        self.advance(1);
        self.sync()
    }
}

#[test]
fn a_hint_of_another_device_brings_its_change_before_the_poll() {
    let mut host = Host::ready();
    // The open of the stream waits for the host and holds nothing back: the
    // first round runs and publishes.
    assert_eq!(host.sync(), first_publication());
    let stream = host.streams();
    // `ready` is a catch-up: a round follows after the Store's window.
    assert_eq!(host.round_after_the_window(), ["pull"]);

    // Another device renames the default Space, and the service tells the
    // stream. The round follows after the window, long before the poll.
    peer_renames(&host.service, "Default", "Peer", 2);
    assert_eq!(
        host.feed(stream, &hint("other-device")),
        StreamDelivery::Taken
    );
    assert_eq!(host.round_after_the_window(), ["pull"]);
    assert!(host.spaces().contains(&"Peer".to_owned()));
    host.close();
}

#[test]
fn bytes_split_at_awkward_places_mean_the_same() {
    let mut host = Host::ready();
    host.sync();
    let stream = host.opened();
    host.head(stream, 200, "text/event-stream; charset=utf-8", &[]);
    // `ready` one byte at a time.
    for byte in READY {
        assert_eq!(host.feed(stream, &[*byte]), StreamDelivery::Taken);
    }
    assert_eq!(host.round_after_the_window(), ["pull"]);
    // A hint split inside a line and inside the UTF-8 of a field, with a
    // heartbeat before it and a CRLF line end.
    let hint = "event: invalidate\r\ndata: {\"namespace\":\"chromium:phi\",\"data_types\":[2000],\"source_client_id\":\"périphérique\"}\r\n\r\n".as_bytes();
    let accent = hint.iter().position(|byte| *byte == 0xC3).unwrap();
    for part in [
        HEARTBEAT,
        &hint[..9],
        &hint[9..accent + 1],
        &hint[accent + 1..hint.len() - 1],
        &hint[hint.len() - 1..],
    ] {
        assert_eq!(host.feed(stream, part), StreamDelivery::Taken);
    }
    assert_eq!(host.round_after_the_window(), ["pull"]);
    host.close();
}

#[test]
fn a_healthy_stream_moves_the_poll_to_its_long_interval_and_its_loss_back() {
    let mut host = Host::ready();
    host.sync();
    let stream = host.streams();
    host.round_after_the_window();
    // The stream stays alive with heartbeats. The poll of a stream that
    // does not work would come after a minute; no round comes.
    for _ in 0..7 {
        assert_eq!(host.feed(stream, HEARTBEAT), StreamDelivery::Taken);
        host.advance(40_000);
        host.quiet();
    }
    // The poll of the healthy stream, five minutes after its `ready`.
    assert_eq!(host.feed(stream, HEARTBEAT), StreamDelivery::Taken);
    host.advance(HEALTHY_POLL_MS - 7 * 40_000 - COALESCE_MS - 1);
    host.quiet();
    host.advance(1);
    host.quiet();
    assert_eq!(host.round_after_the_window(), ["pull"]);

    // The host's connection ends: the poll of a minute comes back, and a new
    // stream is opened after the reconnect's delay of a healthy stream.
    assert_eq!(
        host.deliver(Work::StreamEnded {
            store: host.store,
            stream,
        }),
        StreamDelivery::Taken
    );
    host.advance(1_000);
    let next = host.opened();
    assert_ne!(next, stream);
    host.advance(POLL_MS - 1_000 - 1);
    host.quiet();
    host.advance(1);
    host.quiet();
    assert_eq!(host.round_after_the_window(), ["pull"]);
    host.close();
}

impl Host {
    /// Keeps a healthy stream alive with heartbeats from the end of its
    /// catch-up round up to one millisecond before the poll, five minutes
    /// after its `ready`. No round comes meanwhile.
    fn lives_to_the_poll(&mut self, stream: EffectToken) {
        for _ in 0..7 {
            assert_eq!(self.feed(stream, HEARTBEAT), StreamDelivery::Taken);
            self.advance(40_000);
            self.quiet();
        }
        assert_eq!(self.feed(stream, HEARTBEAT), StreamDelivery::Taken);
        self.advance(HEALTHY_POLL_MS - 7 * 40_000 - COALESCE_MS - 1);
        self.quiet();
    }

    /// The host delivers the end of a stream that the service closed.
    fn ends(&mut self, stream: EffectToken) {
        assert_eq!(
            self.deliver(Work::StreamEnded {
                store: self.store,
                stream,
            }),
            StreamDelivery::Taken
        );
    }
}

/// Device B's pair of rounds every five minutes (2026-12-01). The service
/// ends every stream five minutes after it subscribed it, just before it
/// sends `ready` (its `max_lifetime_seconds`, 300 and at most 300), and the
/// poll of a healthy stream falls due five minutes after that `ready`, as in
/// the pinned Mac coordinator. A host that delivers the end after the poll's
/// deadline gets the poll's round and, about a second later, the catch-up of
/// the new stream's `ready`: two rounds, each by its documented rule. An end
/// that comes before the deadline moves the poll back to a minute, and the
/// new `ready` moves it to five minutes after that: one round.
#[test]
fn a_stream_that_the_service_ends_at_the_poll_costs_the_poll_and_the_catch_up() {
    let mut host = Host::ready();
    host.sync();
    let stream = host.streams();
    assert_eq!(host.round_after_the_window(), ["pull"]);

    // The end comes after the poll's deadline: the poll's round, then the
    // catch-up of the next stream after the reconnect's delay and the window.
    host.lives_to_the_poll(stream);
    host.advance(1);
    host.quiet();
    assert_eq!(host.round_after_the_window(), ["pull"]);
    host.ends(stream);
    host.advance(1_000);
    let next = host.opened();
    host.head(next, 200, "text/event-stream", &[]);
    assert_eq!(host.feed(next, READY), StreamDelivery::Taken);
    assert_eq!(host.round_after_the_window(), ["pull"]);

    // The end comes one millisecond before the deadline: no poll's round,
    // only the catch-up of the stream after it.
    host.lives_to_the_poll(next);
    host.ends(next);
    host.advance(1);
    assert!(host.sync().is_empty());
    host.advance(999);
    let last = host.opened();
    host.head(last, 200, "text/event-stream", &[]);
    assert_eq!(host.feed(last, READY), StreamDelivery::Taken);
    assert_eq!(host.round_after_the_window(), ["pull"]);
    host.advance(COALESCE_MS);
    assert!(host.sync().is_empty());
    host.close();
}

#[test]
fn the_watchdog_closes_a_silent_stream_and_a_new_one_follows() {
    let mut host = Host::ready();
    host.sync();
    let stream = host.streams();
    host.round_after_the_window();
    // Silent for 45 seconds after its last bytes: the core closes the
    // stream on the host, and opens a new one after the reconnect's delay.
    host.advance(WATCHDOG_MS - COALESCE_MS - 1);
    assert!(host.stream_told().is_empty());
    host.advance(1);
    assert_eq!(host.stream_told(), [StreamEvent::Closed(stream)]);
    host.advance(1_000);
    let next = host.opened();
    // An open that the host never answers is given up by the same watchdog.
    host.advance(WATCHDOG_MS - 1);
    assert!(host.stream_told().is_empty());
    host.advance(1);
    assert_eq!(host.stream_told(), [StreamEvent::Closed(next)]);
    // Bytes of a stream that the core closed are not taken.
    assert_eq!(host.feed(stream, READY), StreamDelivery::NotCurrent);
    assert_eq!(host.feed(next, READY), StreamDelivery::NotCurrent);
    // While a newer stream is open, bytes of an earlier one are not taken
    // either, and they raise no round.
    host.advance(4_000);
    let third = host.opened();
    host.head(third, 200, "text/event-stream", &[]);
    assert_eq!(
        host.feed(stream, &hint("other")),
        StreamDelivery::NotCurrent
    );
    assert_eq!(host.feed(third, HEARTBEAT), StreamDelivery::Taken);
    host.advance(COALESCE_MS);
    host.quiet();
    host.close();
}

#[test]
fn a_reconnect_follows_the_backoff_and_the_servers_cooldown() {
    let mut host = Host::ready();
    host.sync();
    // A 503 with a delay: the stream is closed, and no new one opens before
    // the delay is over, while the rounds go on.
    let stream = host.opened();
    host.head(stream, 503, "application/json", &["120"]);
    assert_eq!(host.stream_told(), [StreamEvent::Closed(stream)]);
    host.advance(120_000 - 1);
    let told = host.stream_told();
    assert!(told.is_empty(), "{told:?}");
    host.advance(1);
    let stream = host.opened();
    // A 429 without a delay holds the stream back for the least time.
    host.head(stream, 429, "application/json", &[]);
    assert_eq!(host.stream_told(), [StreamEvent::Closed(stream)]);
    host.advance(STREAM_FLOOR_MS - 1);
    assert!(host.stream_told().is_empty());
    host.advance(1);
    let stream = host.opened();
    // A failure without a delay waits for the backoff, which doubles with
    // each failure up to a minute: 0.8 to 1 times 2^n seconds.
    host.head(stream, 500, "application/json", &[]);
    assert_eq!(host.stream_told(), [StreamEvent::Closed(stream)]);
    // Three failures in a row: the wait is 0.8 to 1 times 8 seconds.
    host.advance(6_400 - 1);
    assert!(host.stream_told().is_empty());
    host.advance(8_000 - 6_400 + 1);
    host.opened();
    host.close();
}

#[test]
fn an_open_that_got_no_answer_needs_no_close_and_is_tried_again() {
    let mut host = Host::ready();
    host.sync();
    let stream = host.opened();
    host.runtime
        .complete_effect(host.handle, stream, EffectResult::StreamOpened(None))
        .unwrap();
    // Nothing is open on the host, so nothing is closed; the first failure
    // waits 0.8 to 1 times 2 seconds.
    assert!(host.stream_told().is_empty());
    host.advance(1_600 - 1);
    assert!(host.stream_told().is_empty());
    host.advance(2_000 - 1_600 + 1);
    assert_ne!(host.opened(), stream);
    host.quiet();
    host.close();
}

#[test]
fn a_wrong_status_or_content_type_is_refused() {
    let mut host = Host::ready();
    host.sync();
    let stream = host.opened();
    host.head(stream, 200, "application/json", &[]);
    assert_eq!(host.stream_told(), [StreamEvent::Closed(stream)]);
    assert_eq!(host.feed(stream, READY), StreamDelivery::NotCurrent);
    host.advance(2_000);
    let stream = host.opened();
    host.head(stream, 403, "text/event-stream", &[]);
    assert_eq!(host.stream_told(), [StreamEvent::Closed(stream)]);
    assert_eq!(host.feed(stream, READY), StreamDelivery::NotCurrent);
    // Bytes before `ready` that name a hint end the stream: the protocol
    // says `ready` first.
    host.advance(4_000);
    let stream = host.opened();
    host.head(stream, 200, "text/event-stream", &[]);
    assert_eq!(host.feed(stream, &hint("other")), StreamDelivery::Taken);
    assert_eq!(host.stream_told(), [StreamEvent::Closed(stream)]);
    host.quiet();
    host.close();
}

#[test]
fn a_token_that_the_service_refuses_on_the_stream_starts_a_new_pass() {
    let mut host = Host::ready();
    host.sync();
    let stream = host.opened();
    host.head(stream, 401, "application/json", &[]);
    assert_eq!(host.stream_told(), [StreamEvent::Closed(stream)]);
    // As after a 401 on a round, the startup checks the device anew.
    host.request(&http::list_devices());
    host.close();
}

#[test]
fn a_host_that_never_polls_accumulates_nothing_of_the_stream() {
    let mut host = Host::ready();
    host.sync();
    let stream = host.opened();
    // The host stops polling. Twenty watchdogs and reconnects pass; the
    // worker sees each time through work that the host sends.
    for _ in 0..20 {
        host.clock.fetch_add(WATCHDOG_MS + 10_000, Ordering::SeqCst);
        host.next_receipt += 1;
        host.runtime
            .submit(host.handle, Work::Receipt(operation(host.next_receipt)))
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));
    }
    // What waits of the stream: the close of the stream that the host had
    // taken, and the latest open. Every other open was taken back unseen.
    let mut opens = 0;
    while let Some(event) = host
        .runtime
        .poll(host.handle, Some(Duration::from_millis(200)))
        .unwrap()
    {
        match event {
            Event::StreamClosed { stream: closed } => assert_eq!(closed, stream),
            Event::Effect {
                effect: Effect::OpenInvalidationStream { .. },
                ..
            } => opens += 1,
            _ => {}
        }
    }
    assert!(opens <= 1, "{opens}");
    host.close();
}

#[test]
fn a_new_pass_of_the_startup_closes_the_stream_and_the_mount_ends_it() {
    let mut host = Host::ready();
    host.sync();
    let stream = host.streams();
    // A new pass of the startup uses a new authorization: the stream of the
    // pass before is closed.
    let ticket = host.unlock();
    host.request(&http::list_devices());
    host.started(ticket, UnlockStart::Started);
    assert_eq!(host.stream_told(), [StreamEvent::Closed(stream)]);
    // The end of the mount ends the stream of the next pass without a
    // word: the host closes the stream of a mount that closes.
    let mut host = Host::ready();
    host.sync();
    let stream = host.streams();
    // The close of the mount tests, which hands over every event.
    let closed = super::super::super::close(&host.runtime, host.handle);
    assert!(
        !closed
            .undelivered
            .iter()
            .any(|event| matches!(event, Event::StreamClosed { .. })),
        "{:?}",
        closed.undelivered
    );
    assert!(
        host.runtime
            .submit(
                host.handle,
                Work::StreamBytes {
                    store: host.store,
                    stream,
                    data: READY.to_vec(),
                }
            )
            .is_err()
    );
}

#[test]
fn the_foreground_starts_the_stream_anew_at_once() {
    let mut host = Host::ready();
    host.sync();
    let stream = host.streams();
    host.round_after_the_window();
    let ticket = host.request_round(SyncDemand::Foreground);
    let told = host.stream_told();
    let answered = host.held.len();
    host.held.retain(|event| {
        !matches!(event, Event::Completed { ticket: answered, completion: Completion::Sync(SyncRequest::Requested) } if *answered == ticket)
    });
    assert_eq!(host.held.len(), answered - 1);
    assert_eq!(told.first(), Some(&StreamEvent::Closed(stream)));
    assert!(
        matches!(told.as_slice(), [_, StreamEvent::Opened(..)]),
        "{told:?}"
    );
    // The foreground also asks for a round now.
    assert_eq!(host.sync(), ["pull"]);
    host.close();
}

#[test]
fn the_echo_of_this_devices_own_commit_costs_one_more_round() {
    let mut host = Host::ready();
    host.sync();
    let stream = host.streams();
    host.round_after_the_window();
    // This device publishes an edit.
    host.rename_default_space("Home");
    host.advance(COALESCE_MS);
    assert_eq!(host.sync(), ["pull", "commit Space 1"]);
    // The service tells every stream of the account, this one too, with
    // this device as the source. The Store takes it as demand like any
    // other hint: one more round, which pulls and publishes nothing.
    let own = host.enrolled.0.device_id().to_owned();
    assert_eq!(host.feed(stream, &hint(&own)), StreamDelivery::Taken);
    assert_eq!(host.round_after_the_window(), ["pull"]);
    // Hints that keep coming within the window are one round: the window
    // runs from the first, and later hints do not move it.
    for _ in 0..5 {
        assert_eq!(host.feed(stream, &hint(&own)), StreamDelivery::Taken);
        host.advance(COALESCE_MS / 5 - 1);
    }
    host.advance(5);
    assert_eq!(host.sync(), ["pull"]);
    host.quiet();
    host.close();
}

/// Where the host offers starting over (ABI 1.62), an SSE `account` event
/// and a stream that reaches `ready` tell the host, once for each, so that
/// it looks for a request to start over; an account event starts no round,
/// and a kind that is not known tells nothing. A host that does not offer
/// it is told nothing, and its stream behaves as before.
#[test]
fn an_account_event_and_a_new_connection_tell_a_host_that_offers_starting_over() {
    for offered in [false, true] {
        OFFERS_START_OVER.with(|offers| offers.set(offered));
        let mut host = Host::ready();
        OFFERS_START_OVER.with(|offers| offers.set(false));
        assert_eq!(host.sync(), first_publication());
        start_over_notices();
        // `ready` may follow a missed account event.
        let stream = host.streams();
        assert_eq!(host.round_after_the_window(), ["pull"]);
        assert_eq!(start_over_notices(), usize::from(offered), "{offered}");
        // An account event: a notice, and no round.
        for kind in ["reset_requested", "reset_resolved"] {
            let event = format!("event: account\ndata: {{\"kind\":\"{kind}\"}}\n\n");
            assert_eq!(host.feed(stream, event.as_bytes()), StreamDelivery::Taken);
            host.advance(COALESCE_MS);
            host.quiet();
            assert_eq!(
                start_over_notices(),
                usize::from(offered),
                "{offered} {kind}"
            );
        }
        // A kind that is not known, a heartbeat and a hint tell nothing.
        let unknown = b"event: account\ndata: {\"kind\":\"account_deleted\"}\n\n";
        assert_eq!(host.feed(stream, unknown), StreamDelivery::Taken);
        assert_eq!(host.feed(stream, HEARTBEAT), StreamDelivery::Taken);
        assert_eq!(
            host.feed(stream, &hint("other-device")),
            StreamDelivery::Taken
        );
        assert_eq!(host.round_after_the_window(), ["pull"]);
        assert_eq!(start_over_notices(), 0, "{offered}");
        host.close();
    }
}
