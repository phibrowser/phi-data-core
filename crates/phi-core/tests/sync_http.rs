use phi_core::sync::http::{self, ReceivedAt};

#[test]
fn http_dates_match_the_independent_pinned_native_parser() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../compatibility/http-date.json")).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        assert_eq!(
            case["header"].as_str().and_then(http::date_ms),
            case["milliseconds"].as_i64(),
            "{case}"
        );
    }
}

#[test]
fn retry_after_uses_server_date_or_corrected_wall_time_but_returns_a_duration() {
    let now = ReceivedAt {
        wall_ms: 0,
        monotonic_ms: 123,
    };
    let date = "Sun, 06 Nov 1994 08:49:37 GMT";
    let later = "Sun, 06 Nov 1994 08:50:37 GMT";
    let sample = http::inspect(&[("dAtE", date), ("retry-after", later)], now, 0).unwrap();
    assert_eq!(sample.server_date_ms, Some(784_111_777_000));
    assert_eq!(sample.retry_after_ms, Some(60_000));
    assert_eq!(
        http::inspect(&[("Retry-After", later)], now, 784_111_777_000)
            .unwrap()
            .retry_after_ms,
        Some(60_000)
    );
    for (raw, expected) in [
        ("120", Some(120_000)),
        (" 005\t", Some(5000)),
        ("0", Some(0)),
        ("-1", None),
        ("+1", None),
        ("0.5", None),
        ("", None),
        ("18446744073709551615", Some(u64::MAX)),
        ("18446744073709551616", Some(u64::MAX)),
        ("5, 10", None),
        ("5\r\nX: y", None),
    ] {
        assert_eq!(
            http::inspect(&[("Retry-After", raw)], now, 0)
                .unwrap()
                .retry_after_ms,
            expected,
            "{raw:?}"
        );
    }
    assert_eq!(
        http::inspect(&[("Date", later), ("Retry-After", date)], now, 0)
            .unwrap()
            .retry_after_ms,
        Some(0)
    );
}

#[test]
fn duplicate_or_oversized_fields_never_choose_an_arbitrary_server_clock_or_delay() {
    let now = ReceivedAt::default();
    let date = "Sun, 06 Nov 1994 08:49:37 GMT";
    assert_eq!(
        http::inspect(
            &[
                ("Date", date),
                ("date", date),
                ("Retry-After", "5"),
                ("retry-after", "10")
            ],
            now,
            0
        )
        .unwrap(),
        http::Observation::default()
    );
    assert_eq!(
        http::inspect(&vec![("X", "x"); 129], now, 0),
        Err(http::Error::TooLarge)
    );
    assert_eq!(
        http::inspect(&[("X", &"x".repeat(http::MAX_HEADER_BYTES))], now, 0),
        Err(http::Error::TooLarge)
    );
    for invalid in [
        "Sun, 06 Nov 1994 08:49:37 GMT\r\n",
        "Sun, 06 Nov 1994 08:49:37 GMT\0",
        "Ｓun, 06 Nov 1994 08:49:37 GMT",
    ] {
        assert_eq!(http::date_ms(invalid), None);
    }
}

#[test]
fn frozen_service_capacity_responses_feed_the_separate_stream_retry_policy() {
    use phi_core::sync::invalidation::Reconnect;
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../compatibility/sync-transport.json")).unwrap();
    let mut checked = 0;
    for case in fixture["cases"].as_array().unwrap() {
        if case["status"].as_u64() != Some(503) {
            continue;
        }
        let retry = case["retry_after"].as_str().unwrap();
        let delay = http::inspect(&[("Retry-After", retry)], ReceivedAt::default(), 0)
            .unwrap()
            .retry_after_ms;
        let mut policy = Reconnect::default();
        policy.ended(100, false, delay, 0);
        assert_eq!(policy.deadline(), 5100, "{case}");
        checked += 1;
    }
    assert_eq!(checked, 3);
}

#[test]
fn only_the_typed_service_gzip_size_guard_proves_this_attempt_was_not_dispatched() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../compatibility/sync-transport.json")).unwrap();
    let mut proven = 0;
    for case in fixture["cases"].as_array().unwrap() {
        let response = serde_json::to_vec(&case["response"]).unwrap();
        let result =
            http::service_size_rejection(case["status"].as_u64().unwrap() as u16, &response);
        let expected = case["response"]["code"].as_str() == Some("body_too_large");
        assert_eq!(result, expected, "{case}");
        if result {
            assert_eq!(case["command_calls"], 0);
            proven += 1;
        }
    }
    assert_eq!(proven, 3);
    for body in [
        r#"{"code":"body_too_large","httpStatus":413,"message":"decompressed body exceeds limit"}"#,
        r#"{"code":"body_too_large","httpStatus":200,"message":"decompressed body exceeds limit","requestId":""}"#,
        r#"{"code":"body_too_large","code":"other","httpStatus":413,"message":"decompressed body exceeds limit","requestId":""}"#,
        r#"{"code":"body_too_large","httpStatus":413,"message":"decompressed body exceeds limit","requestId":"","future":"unknown"}"#,
    ] {
        assert!(!http::service_size_rejection(413, body.as_bytes()));
    }
}

#[test]
fn a_command_is_a_post_of_raw_bytes_under_the_id_of_the_device() {
    use phi_core::keys::http::{Body, Method};
    // The GetUpdates request of the reviewed Mac client, case `empty`.
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../compatibility/pairing-preview.json")).unwrap();
    let body: Vec<u8> = fixture["cases"][0]["requests"][0]
        .as_str()
        .unwrap()
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    assert_eq!(body, phi_core::wire::updates::request(b"", "").unwrap());
    let request = http::command("dGVzdC1kZXZpY2UtaWQx", &body).unwrap();
    assert_eq!(request.method, Method::Post);
    assert_eq!(
        request.path,
        "/chromium-sync/phi/command/?client_id=dGVzdC1kZXZpY2UtaWQx"
    );
    assert_eq!(request.body, Some(Body::Octets(body.clone())));
    // Every character that a device ID can have stands in a query as itself.
    let plain = "AZaz09_-AZaz09_-";
    assert_eq!(
        http::command(plain, &[]).unwrap().path,
        format!("/chromium-sync/phi/command/?client_id={plain}")
    );
    // An ID that the service refuses makes no request, so nothing else can
    // enter the query.
    for id in [
        "",
        "short",
        "with space1",
        "a/b/c/d/e",
        "device&client_id=other",
        "percent%20id",
        "question?id",
        "fragment#id",
    ] {
        assert_eq!(http::command(id, &body), None, "{id:?}");
    }
}
