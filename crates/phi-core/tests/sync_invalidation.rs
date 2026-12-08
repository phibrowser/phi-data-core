use phi_core::sync::invalidation::{
    self as sse, AccountEvent, Connection, Demand, Error, Event, Hint, Parser, Pending, Reconnect,
};

#[test]
fn incremental_parser_matches_all_independent_native_cases() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../compatibility/sync-invalidation.json"
    ))
    .unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let mut parser = Parser::default();
        let mut events = Vec::new();
        let mut error = None;
        for chunk in case["chunks"].as_array().unwrap() {
            let bytes: Vec<_> = chunk
                .as_str()
                .unwrap()
                .as_bytes()
                .chunks_exact(2)
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect();
            match parser.feed(&bytes) {
                Ok(output) => events.extend(output),
                Err(failure) => {
                    error = Some(match failure {
                        Error::MalformedEvent => "malformedEvent",
                        Error::OversizedEvent => "oversizedEvent",
                        _ => panic!("{failure:?}"),
                    });
                    assert_eq!(parser.feed(b"\n\n"), Err(Error::Poisoned));
                    break;
                }
            }
        }
        assert_eq!(error, case["error"].as_str(), "{}", case["case"]);
        assert_eq!(
            serde_json::to_value(events).unwrap(),
            case["events"],
            "{}",
            case["case"]
        );
    }
}

/// Which hints name a Profile, against the Mac development line reviewed at
/// `3d5863f2` (`compatibility/sync-hint-profiles.json`): a hint that the Mac
/// holds invalid closes the stream here too, and a valid one names a Profile
/// exactly when its segment after `chromium:` is a UUID, unchanged.
#[test]
fn a_hint_names_a_profile_only_for_a_uuid_segment_as_the_mac_does() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../compatibility/sync-hint-profiles.json"
    ))
    .unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert!(cases.len() >= 38);
    for case in cases {
        let namespace = case["namespace"].as_str().unwrap();
        let data = serde_json::json!({"namespace": namespace, "data_types": [1],
            "source_client_id": "peer"});
        let event = format!("event: invalidate\ndata: {data}\n\n");
        let mut parser = Parser::default();
        match parser.feed(event.as_bytes()) {
            Ok(events) => {
                assert!(case["valid"].as_bool().unwrap(), "{namespace}");
                let [Event::Invalidate(hint)] = events.as_slice() else {
                    panic!("{namespace} {events:?}");
                };
                assert_eq!(hint.profile(), case["profile"].as_str(), "{namespace}");
            }
            Err(error) => {
                assert_eq!(error, Error::MalformedEvent, "{namespace}");
                assert!(!case["valid"].as_bool().unwrap(), "{namespace}");
            }
        }
    }
}

fn open(now: u64) -> Connection {
    let mut stream = Connection::new(now);
    stream
        .open(200, &[("Content-Type", "text/event-stream; charset=utf-8")])
        .unwrap();
    stream
}
#[test]
fn ready_requires_valid_headers_and_watchdog_is_not_kept_alive_by_unready_comments() {
    for (status, headers) in [
        (503, vec![("Content-Type", "text/event-stream")]),
        (200, vec![]),
        (200, vec![("Content-Type", "application/json")]),
        (
            200,
            vec![
                ("Content-Type", "text/event-stream"),
                ("content-type", "text/event-stream"),
            ],
        ),
    ] {
        assert_eq!(
            Connection::new(0).open(status, &headers),
            Err(Error::InvalidResponse)
        );
    }
    let mut stream = open(10);
    assert_eq!(
        stream.feed(45_000, b":still waiting\n").unwrap(),
        vec![Event::Heartbeat]
    );
    assert_eq!(stream.deadline(), 45_010);
    assert_eq!(
        stream.feed(45_010, b"event: ready\ndata: {}\n\n"),
        Err(Error::Watchdog)
    );
    let mut stream = open(10);
    stream.feed(20, b"event: ready\ndata: {}\n\n").unwrap();
    assert!(stream.healthy());
    stream.feed(40_000, b":heart").unwrap();
    assert_eq!(stream.deadline(), 85_000);
    stream.feed(50_000, b"").unwrap();
    assert_eq!(stream.deadline(), 85_000);
}

#[test]
fn invalidation_before_ready_and_malformed_chunks_never_make_a_connection_healthy() {
    let mut stream = open(0);
    assert_eq!(stream.feed(0, b"event: invalidate\ndata: {\"namespace\":\"chromium:phi\",\"data_types\":[2000],\"source_client_id\":\"p\"}\n\nevent: ready\ndata: {}\n\n"), Err(Error::MalformedEvent));
    assert!(!stream.healthy());
    let mut stream = open(0);
    assert_eq!(
        stream.feed(0, b"event: ready\ndata: {}\n\nevent: ready\ndata: []\n\n"),
        Err(Error::MalformedEvent)
    );
    assert!(!stream.healthy());
    assert_eq!(
        Parser::default().feed(&vec![b'\n'; sse::MAX_CHUNK_BYTES + 1]),
        Err(Error::OversizedChunk)
    );
}

#[test]
fn reconnect_exponential_jitter_is_bounded_and_retry_after_is_a_floor() {
    let mut retry = Reconnect::default();
    for expected in [2000, 4000, 8000, 16000, 32000, 60000, 60000] {
        retry.ended(10, false, None, u16::MAX);
        assert_eq!(retry.deadline(), 10 + expected);
    }
    retry.ended(10, true, None, 0);
    assert_eq!(retry.deadline(), 810);
    retry.ended(20, false, Some(100_000), 0);
    assert_eq!(retry.deadline(), 100_020);
    retry.ended(20, true, Some(u64::MAX), 0);
    assert_eq!(retry.deadline(), u64::MAX);
}

fn hint(namespace: &str, types: Vec<i32>, peer: &str) -> Hint {
    Hint {
        namespace: format!("chromium:{namespace}"),
        data_types: types,
        source_client_id: peer.into(),
    }
}
#[test]
fn stalled_routing_is_bounded_and_merges_types_and_source_provenance() {
    let mut pending = Pending::default();
    pending.insert(hint("phi", vec![2, 1], "a"));
    pending.insert(hint("phi", vec![2, 3], "b"));
    assert_eq!(
        pending.take(),
        Some(Demand::Changes(vec![hint("phi", vec![1, 2, 3], "")]))
    );
    assert_eq!(pending.take(), None);
    for index in 0..129 {
        pending.insert(hint(&format!("p{index}"), vec![1], "a"));
    }
    assert_eq!(pending.take(), Some(Demand::CatchUp));
    pending.insert(hint("phi", (1..=64).collect(), "a"));
    pending.insert(hint("phi", vec![65], "a"));
    assert_eq!(pending.take(), Some(Demand::CatchUp));
    pending.catch_up();
    pending.insert(hint("phi", vec![1], "a"));
    assert_eq!(pending.take(), Some(Demand::CatchUp));
}

/// The sync service's account purge (PHI-1797 reset, PHI-1798 deletion) emits
/// ordinary invalidation hints with an empty `source_client_id`, one per
/// namespace, in one burst. They decode and route like any other hint.
#[test]
fn account_purge_burst_with_empty_source_decodes_and_routes_per_namespace() {
    let mut stream = open(0);
    stream.feed(1, b"event: ready\ndata: {}\n\n").unwrap();
    let burst = b"event: invalidate\ndata: {\"namespace\":\"chromium:phi\",\"data_types\":[2000,2001],\"source_client_id\":\"\"}\n\nevent: invalidate\ndata: {\"namespace\":\"chromium:work\",\"data_types\":[1],\"source_client_id\":\"\"}\n\n";
    let events = stream.feed(2, burst).unwrap();
    assert_eq!(
        events,
        vec![
            Event::Invalidate(hint("phi", vec![2000, 2001], "")),
            Event::Invalidate(hint("work", vec![1], "")),
        ]
    );
    let mut pending = Pending::default();
    for event in events {
        let Event::Invalidate(h) = event else {
            panic!()
        };
        pending.insert(h);
    }
    // A peer's hint for the same namespace in the same burst merges; the
    // differing source is cleared, never attributed to either.
    pending.insert(hint("phi", vec![3], "peer"));
    assert_eq!(
        pending.take(),
        Some(Demand::Changes(vec![
            hint("phi", vec![3, 2000, 2001], ""),
            hint("work", vec![1], ""),
        ]))
    );
    assert_eq!(pending.take(), None);
}

/// The SSE `account` event, read as the Mac client at `3d5863f2` reads it
/// (`compatibility/sync-account-events.json`): a known kind is an event, an
/// unknown one is ignored, and data that is no object with a string `kind`
/// is malformed.
#[test]
fn the_account_event_reads_as_the_reviewed_mac_client_reads_it() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../compatibility/sync-account-events.json"
    ))
    .unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 22);
    for case in cases {
        let mut parser = Parser::default();
        let mut events = Vec::new();
        let mut error = None;
        for chunk in case["chunks"].as_array().unwrap() {
            let bytes: Vec<_> = chunk
                .as_str()
                .unwrap()
                .as_bytes()
                .chunks_exact(2)
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect();
            match parser.feed(&bytes) {
                Ok(output) => events.extend(output),
                Err(Error::MalformedEvent) => {
                    error = Some("malformedEvent");
                    break;
                }
                Err(other) => panic!("{other:?}"),
            }
        }
        let read: Vec<serde_json::Value> = events
            .iter()
            .map(|event| match event {
                Event::Ready => serde_json::json!({"type": "ready"}),
                Event::Heartbeat => serde_json::json!({"type": "heartbeat"}),
                Event::Invalidate(hint) => {
                    serde_json::json!({"type": "invalidate", "namespace": hint.namespace})
                }
                Event::Account(kind) => serde_json::json!({
                    "type": "account",
                    "kind": match kind {
                        AccountEvent::ResetRequested => "reset_requested",
                        AccountEvent::ResetResolved => "reset_resolved",
                    },
                }),
            })
            .collect();
        assert_eq!(error, case["error"].as_str(), "{}", case["case"]);
        assert_eq!(
            serde_json::Value::from(read),
            case["events"],
            "{}",
            case["case"]
        );
    }
}
