//! The request that opens the invalidation stream, against the reviewed Mac
//! client (`compatibility/sync-stream-request.json`, recorded from its
//! source). The core names the path and the query; the host adds what the
//! fixture shows the client adds.
use phi_core::sync::{http, invalidation};

fn fixture() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../../compatibility/sync-stream-request.json"
    ))
    .unwrap()
}

fn case<'a>(fixture: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap()
}

/// The Store's path of the stream (`StreamHandle::path`).
const STREAM_PATH: &str = "/sync/invalidations";

#[test]
fn the_path_and_query_are_those_of_the_reviewed_client() {
    let fixture = fixture();
    let ok = case(&fixture, "stream_open_ok");
    let requests = ok["requests"].as_array().unwrap();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    let device = ok["device"].as_str().unwrap();
    assert_eq!(
        http::invalidation_stream(STREAM_PATH, device).unwrap(),
        format!(
            "{}?{}",
            request["path"].as_str().unwrap(),
            request["query"].as_str().unwrap()
        )
    );
    // A device ID that the service refuses names no stream.
    assert_eq!(http::invalidation_stream(STREAM_PATH, "short"), None);
    assert_eq!(http::invalidation_stream(STREAM_PATH, "a device id"), None);
}

#[test]
fn the_host_adds_what_the_reviewed_client_adds() {
    let fixture = fixture();
    for case in fixture["cases"].as_array().unwrap() {
        for request in case["requests"].as_array().unwrap() {
            // A GET without a body, with the account's bearer token, asking
            // for an event stream, without cookies and without a cache.
            assert_eq!(request["method"], "GET", "{}", case["name"]);
            assert_eq!(request["has_body"], false);
            assert_eq!(request["authorization"], "Bearer synthetic-token");
            assert_eq!(request["accept"], "text/event-stream");
            assert_eq!(request["handles_cookies"], false);
            assert_eq!(request["cookie"], serde_json::Value::Null);
            assert_eq!(request["ignores_cache"], true);
        }
    }
    // A redirect is not followed: one request, and the answer is an error.
    let redirect = case(&fixture, "stream_open_redirect");
    assert_eq!(redirect["requests"].as_array().unwrap().len(), 1);
    assert_eq!(redirect["result"]["kind"], "http");
    // Without a token nothing is sent.
    let no_token = case(&fixture, "stream_open_no_token");
    assert!(no_token["requests"].as_array().unwrap().is_empty());
}

#[test]
fn what_the_reviewed_client_accepts_the_connection_accepts() {
    // The client opens a stream on a status of 200 with an event stream as
    // its content type, parameters allowed, and on nothing else; so does the
    // core's connection.
    let fixture = fixture();
    for case in fixture["cases"].as_array().unwrap() {
        let Some(status) = case["status"].as_u64() else {
            continue;
        };
        // No answer came for a redirect, or for a request that was not sent.
        if case["redirect"] == true || case["requests"].as_array().unwrap().is_empty() {
            continue;
        }
        let content_type = case["content_type"].as_str().unwrap();
        let mut connection = invalidation::Connection::new(0);
        let opened = connection
            .open(status as u16, &[("Content-Type", content_type)])
            .is_ok();
        assert_eq!(
            opened,
            case["result"]["kind"] == "ended",
            "{}",
            case["name"]
        );
        // The client hands on the body in the order in which it came; the
        // parts, joined, are the body.
        if opened {
            let body: String = case["chunks"]
                .as_array()
                .unwrap()
                .iter()
                .map(|chunk| chunk.as_str().unwrap())
                .collect();
            let received: String = case["received"]
                .as_array()
                .unwrap()
                .iter()
                .map(|part| part.as_str().unwrap())
                .collect();
            assert_eq!(received, body, "{}", case["name"]);
        }
    }
}
