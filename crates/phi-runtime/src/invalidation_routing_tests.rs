//! The routing of the invalidation stream's hints to Chromium's own sync,
//! through the runtime, with the synthetic host of the stream witnesses. The
//! worker's clock is moved by the test.
use super::*;
use crate::{ChromiumInvalidation, ProfileInvalidation};

/// A hint of Chromium's data of the account's Profile `profile`.
fn profile_hint(profile: &str, types: &[u32], source: &str) -> Vec<u8> {
    let types: Vec<String> = types.iter().map(u32::to_string).collect();
    format!(
        "event: invalidate\ndata: {{\"namespace\":\"chromium:{profile}\",\"data_types\":[{}],\"source_client_id\":\"{source}\"}}\n\n",
        types.join(",")
    )
    .into_bytes()
}

fn profiles(hints: &[(&str, &[u32], &str)]) -> ChromiumInvalidation {
    ChromiumInvalidation::Profiles(
        hints
            .iter()
            .map(|(profile, types, client)| ProfileInvalidation {
                profile: (*profile).into(),
                data_types: types.to_vec(),
                excluding_client: (*client).into(),
            })
            .collect(),
    )
}

/// Two Profiles of the account, in the order of their namespaces.
const HOME: &str = "5f0e0d1c-0000-4000-8000-0000000000a1";
const WORK: &str = "5f0e0d1c-0000-4000-8000-0000000000b2";
/// The account's Profile number `index`, in the order of the numbers.
fn numbered(index: u32) -> String {
    format!("5f0e0d1c-0000-4000-8000-{index:012}")
}

const CATCH_UP: ChromiumInvalidation = ChromiumInvalidation::CatchUp {
    user_initiated: false,
};

impl Host {
    /// Hands bytes of a stream to the core without taking anything that
    /// the core says: the host does not poll.
    fn feed_unpolled(&mut self, stream: EffectToken, data: Vec<u8>) {
        self.runtime
            .submit(
                self.handle,
                Work::StreamBytes {
                    store: self.store,
                    stream,
                    data,
                },
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));
    }

    /// Moves the worker's clock forward and wakes the worker, without taking
    /// anything that the core says. Returns the ticket of the work that woke
    /// it.
    fn advance_unpolled(&mut self, ms: u64) -> Ticket {
        self.clock.fetch_add(ms, Ordering::SeqCst);
        self.next_receipt += 1;
        let ticket = self
            .runtime
            .submit(self.handle, Work::Receipt(operation(self.next_receipt)))
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));
        ticket
    }

    /// What waited for the host up to the answer to `ticket`, taken as a
    /// host takes it: what the core said before that answer.
    fn waiting_until(&mut self, ticket: Ticket) -> Vec<Event> {
        let mut events = Vec::new();
        loop {
            let event = self
                .runtime
                .poll(self.handle, Some(WAIT))
                .unwrap()
                .expect("the answer");
            if keys_notice(&event) {
                continue;
            }
            let last =
                matches!(&event, Event::Completed { ticket: answered, .. } if *answered == ticket);
            events.push(event);
            if last {
                return events;
            }
        }
    }

    /// Everything that waits for the host, taken as a host takes it.
    fn waiting(&mut self) -> Vec<Event> {
        let mut events = Vec::new();
        while let Some(event) = self
            .runtime
            .poll(self.handle, Some(Duration::from_millis(200)))
            .unwrap()
        {
            if !keys_notice(&event) {
                events.push(event);
            }
        }
        events
    }
}

impl Host {
    /// Answers everything that a pass of the startup and the rounds ask for
    /// until the worker rests (`Rest`; until 2026-12-01 until 300 ms passed
    /// without an event, which a pass's steps under load outlasted).
    fn passes(&mut self) {
        let mut rest = Rest::default();
        loop {
            let event = match self.held.pop_front() {
                Some(event) => Some(event),
                None => rest.next(&self.runtime, self.handle, self.store),
            };
            match event {
                None => return,
                Some(Event::Sync(status)) => self.statuses.push(status),
                Some(Event::Changed { .. }) => {}
                Some(Event::Effect {
                    token,
                    effect: Effect::ObserveProfiles,
                }) => self.give_profiles(token),
                Some(Event::Effect {
                    token,
                    effect: Effect::Http(request),
                }) => {
                    if request == self.enrolled.envelope_request() {
                        self.answer(token, self.enrolled.device_envelope());
                    } else if request == http::domain_key() {
                        self.answer(token, self.enrolled.domain_key());
                    } else if request == profile_list_request() {
                        self.answer(token, ok(self.enrolled.0.profile_list()));
                    } else if request == profile_key_request() {
                        self.answer(token, ok(self.enrolled.0.profile_key()));
                    } else {
                        self.serve(token, request);
                    }
                }
                Some(other) => panic!("{other:?}"),
            }
        }
    }

    /// The request for a round `ticket` was answered among what the host
    /// keeps for the next reader; the answer is taken off.
    fn answered(&mut self, ticket: Ticket) {
        let kept = self.held.len();
        self.held.retain(|event| {
            !matches!(event, Event::Completed { ticket: answered, completion: Completion::Sync(SyncRequest::Requested) } if *answered == ticket)
        });
        assert_eq!(self.held.len(), kept - 1, "{:?}", self.held);
    }
}

fn words(events: &[Event]) -> Vec<ChromiumInvalidation> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::ChromiumInvalidation(word) => Some(word.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn a_hint_of_a_profile_reaches_the_host_once_with_its_types_and_client() {
    let mut host = Host::ready();
    host.sync();
    let stream = host.streams();
    // `ready` is a catch-up for Chromium as for the core: every Profile.
    assert_eq!(host.round_after_the_window(), ["pull"]);
    assert_eq!(routed(), [CATCH_UP]);

    // Hints of two Profiles of the account, one of Phi's own data and one of
    // another product of the account. After the Store's window the host is
    // told once, with the types of a Profile joined, in the order of the
    // namespaces, without Phi's hint, which is the core's (its round runs as
    // well), and without the other product's, which names no Profile.
    for data in [
        profile_hint(WORK, &[32904], "other-device"),
        hint("other-device"),
        profile_hint("folio", &[32904], "other-device"),
        profile_hint(WORK, &[37702], "other-device"),
        profile_hint(HOME, &[32904], "third-device"),
    ] {
        assert_eq!(host.feed(stream, &data), StreamDelivery::Taken);
    }
    assert_eq!(host.round_after_the_window(), ["pull"]);
    assert_eq!(
        routed(),
        [profiles(&[
            (HOME, &[32904], "third-device"),
            (WORK, &[32904, 37702], "other-device"),
        ])]
    );
    host.advance(COALESCE_MS);
    host.quiet();
    assert!(routed().is_empty());

    // Hints of one Profile from two clients exclude none of them.
    for source in ["other-device", "third-device"] {
        assert_eq!(
            host.feed(stream, &profile_hint(WORK, &[32904], source)),
            StreamDelivery::Taken
        );
    }
    assert_eq!(host.round_after_the_window(), ["pull"]);
    assert_eq!(routed(), [profiles(&[(WORK, &[32904], "")])]);

    // Hints of Phi's data alone tell the host nothing.
    assert_eq!(
        host.feed(stream, &hint("other-device")),
        StreamDelivery::Taken
    );
    assert_eq!(host.round_after_the_window(), ["pull"]);
    assert!(routed().is_empty());
    host.close();
}

#[test]
fn hints_for_a_host_that_does_not_poll_leave_one_word() {
    let mut host = Host::ready();
    host.sync();
    let stream = host.streams();
    host.round_after_the_window();
    assert_eq!(routed(), [CATCH_UP]);

    // The host stops polling. A hint, and after the window its word waits.
    host.feed_unpolled(stream, profile_hint(&numbered(0), &[32904], "other"));
    host.advance_unpolled(COALESCE_MS);
    // Hints of 200 more Profiles, more than the Store keeps, and two more
    // windows.
    let many: Vec<u8> = (1..=200)
        .flat_map(|index| profile_hint(&numbered(index), &[32904], "other"))
        .collect();
    host.feed_unpolled(stream, many);
    host.advance_unpolled(COALESCE_MS);
    host.feed_unpolled(stream, profile_hint(&numbered(201), &[32904], "other"));
    let last = host.advance_unpolled(COALESCE_MS);
    // One word waits: the first. The core took nothing more from the Store
    // while it waited.
    let waited = host.waiting_until(last);
    assert_eq!(
        words(&waited),
        [profiles(&[(&numbered(0), &[32904], "other")])],
        "{waited:?}"
    );
    // Taking it lets the core take what the Store kept: hints of more
    // Profiles than its bound became one catch-up.
    let next = host.waiting();
    assert_eq!(words(&next), [CATCH_UP], "{next:?}");
    assert!(words(&host.waiting()).is_empty());
    host.close();
}

#[test]
fn the_routing_and_the_round_do_not_wait_for_each_other() {
    let mut host = Host::ready();
    host.sync();
    let stream = host.streams();
    host.round_after_the_window();
    assert_eq!(routed(), [CATCH_UP]);
    // A hint, and the end of the window: the round asks for the native
    // Profile list, and the word for Chromium is handed out too, before the
    // host answered the one or took the other.
    assert_eq!(
        host.feed(stream, &profile_hint(WORK, &[32904], "other")),
        StreamDelivery::Taken
    );
    host.advance_unpolled(COALESCE_MS);
    let waited = host.waiting();
    assert!(
        waited.iter().any(|event| matches!(
            event,
            Event::Effect {
                effect: Effect::ObserveProfiles,
                ..
            }
        )),
        "{waited:?}"
    );
    assert_eq!(
        words(&waited),
        [profiles(&[(WORK, &[32904], "other")])],
        "{waited:?}"
    );
    // The round goes on when the host answers it.
    host.held.extend(
        waited
            .into_iter()
            .filter(|event| matches!(event, Event::Effect { .. })),
    );
    assert_eq!(host.sync(), ["pull"]);

    // A round that runs already, and waits for the host: the word of a hint
    // that came meanwhile does not wait for its end.
    host.rename_default_space("Home");
    host.advance(COALESCE_MS);
    assert!(host.stream_told().is_empty());
    assert!(
        host.held.iter().any(|event| matches!(
            event,
            Event::Effect {
                effect: Effect::ObserveProfiles,
                ..
            }
        )),
        "{:?}",
        host.held
    );
    assert_eq!(
        host.feed(stream, &profile_hint(HOME, &[32904], "other")),
        StreamDelivery::Taken
    );
    host.advance_unpolled(COALESCE_MS);
    let waited = host.waiting();
    assert_eq!(
        words(&waited),
        [profiles(&[(HOME, &[32904], "other")])],
        "{waited:?}"
    );
    host.held.extend(
        waited
            .into_iter()
            .filter(|event| matches!(event, Event::Effect { .. })),
    );
    let commands = host.sync();
    assert!(
        commands.contains(&"commit Space 1".to_owned()),
        "{commands:?}"
    );
    host.close();
}

#[test]
fn sync_now_routes_a_catch_up_that_the_user_asked_for() {
    let mut host = Host::ready();
    host.sync();
    // The stream is not open yet. The user asks for sync: a round, and a
    // catch-up for Chromium that says that the user asked for it.
    let ticket = host.request_round(SyncDemand::User);
    host.nudge();
    host.advance(COALESCE_MS);
    host.answered(ticket);
    assert_eq!(host.sync(), ["pull"]);
    assert_eq!(
        routed(),
        [ChromiumInvalidation::CatchUp {
            user_initiated: true
        }]
    );
    // The mark goes with that catch-up only: the stream's `ready` is a
    // catch-up that nobody asked for.
    host.streams();
    assert_eq!(host.round_after_the_window(), ["pull"]);
    assert_eq!(routed(), [CATCH_UP]);
    // The app's foreground is a catch-up too, and not the user's.
    let ticket = host.request_round(SyncDemand::Foreground);
    host.stream_told();
    host.advance(COALESCE_MS);
    host.answered(ticket);
    assert_eq!(host.sync(), ["pull"]);
    assert_eq!(routed(), [CATCH_UP]);
    host.close();
}

#[test]
fn nothing_is_routed_after_the_pass_ended() {
    let mut host = Host::ready();
    host.sync();
    let stream = host.streams();
    host.round_after_the_window();
    assert_eq!(routed(), [CATCH_UP]);
    // A hint, and a new pass of the startup before the window is over: the
    // stream of the pass before is closed, and its hint is not routed.
    assert_eq!(
        host.feed(stream, &profile_hint(WORK, &[32904], "other")),
        StreamDelivery::Taken
    );
    let ticket = host.unlock();
    let list = host.request(&http::list_devices());
    host.started(ticket, UnlockStart::Started);
    assert_eq!(host.stream_told(), [StreamEvent::Closed(stream)]);
    host.advance(COALESCE_MS);
    host.quiet();
    assert!(routed().is_empty());

    // The new pass reaches `Ready`. The Store dropped the hint with the
    // authorization of the pass before; no word names it. The catch-up that
    // the Store asks for itself when the pass's Profile maintenance resumes
    // the rounds is routed after its window, before the next stream says
    // anything.
    host.answer(list, host.enrolled.devices("active"));
    host.statuses.clear();
    host.passes();
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
    assert!(routed().is_empty());
    host.advance(COALESCE_MS);
    host.quiet();
    assert_eq!(routed(), [CATCH_UP]);
    host.close();
}
