use super::*;
use serde_json::Value;

const OP: &str = "032169a1-118a-4cd9-987e-954bfab287e9";

fn standard_bytes(text: &str) -> Vec<u8> {
    standard().decode(text).unwrap()
}

/// What the reviewed Mac client's reading of a case means here.
fn expected_resolution(status: Option<u64>, body: &str, result: &Value) -> Resolved {
    match result["kind"].as_str().unwrap() {
        "value" => Resolved::Done,
        "join" => match result["error"].as_str().unwrap() {
            "notPending" => Resolved::NotPending,
            "notFound" => Resolved::Missing,
            "invalidRequest" => Resolved::Invalid,
            // An approve or a deny answered 429 is no answer the service
            // gives; nothing is known.
            "tooManyPending" => Resolved::Unavailable,
            other => panic!("{other}"),
        },
        "http" => match status {
            Some(401) => Resolved::Unauthorized,
            // Named here, a failed request for the Mac client.
            Some(403) if body.contains("\"not_enrolled\"") => Resolved::NotEnrolled,
            _ => Resolved::Unavailable,
        },
        _ => Resolved::Unavailable,
    }
}

fn listed(value: &Value) -> JoinRequest {
    JoinRequest {
        request_id: value["request_id"].as_str().unwrap().into(),
        public_key: standard_bytes(value["key"].as_str().unwrap()),
        name: value["name"].as_str().unwrap().into(),
        platform: value["platform"].as_str().unwrap().into(),
        status: value["status"].as_str().unwrap().into(),
        created_ms: value["created_ms"].as_i64().unwrap(),
        expires_ms: None,
    }
}

#[test]
fn requests_and_readings_follow_the_reviewed_mac_client() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../compatibility/join-request-http.json"
    ))
    .unwrap();
    assert_eq!(fixture["format"], 1);
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 101);
    let mut posts = 0;
    let mut differences = Vec::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let call = case["call"].as_str().unwrap();
        let arguments = &case["arguments"];
        let argument = |key: &str| arguments[key].as_str().unwrap();
        let request = match call {
            // The legacy unbound request is never sent from here (S1); the
            // cases are the reference of the legacy-shaped peer of the tests.
            "postJoinRequest" => {
                posts += 1;
                continue;
            }
            "listPendingJoinRequests" => Some(pending()),
            "getJoinRequest" => request(argument("id")),
            "approveJoinRequest" => approve(
                argument("id"),
                &standard_bytes(argument("envelope")),
                argument("device"),
                None,
            ),
            "denyJoinRequest" => deny(argument("id")),
            other => panic!("{other}"),
        };
        let sent = &case["request"];
        let Some(request) = request else {
            // A request ID that is no plain token makes no request here.
            differences.push(name);
            continue;
        };
        if !sent.is_null() {
            let method = match request.method {
                Method::Get => "GET",
                Method::Post => "POST",
                Method::Put | Method::Patch => panic!("{name}"),
            };
            assert_eq!(sent["method"], method, "{name}");
            let full = match sent["query"].as_str() {
                Some(query) => format!("{}?{query}", sent["path"].as_str().unwrap()),
                None => sent["path"].as_str().unwrap().to_owned(),
            };
            assert_eq!(full, request.path, "{name}");
            match &request.body {
                None => assert!(sent["body"].is_null(), "{name}"),
                Some(Body::Json(body)) => {
                    assert_eq!(sent["content_type"], "application/json", "{name}");
                    assert_eq!(
                        serde_json::from_slice::<Value>(body).unwrap(),
                        sent["body"],
                        "{name}"
                    );
                }
                Some(Body::Octets(_)) => panic!("{name}"),
            }
            assert_eq!(
                sent["ignores_cache"].as_bool().unwrap(),
                request.method == Method::Get,
                "{name}"
            );
        }
        let body = case["body"].as_str().unwrap();
        let status = case["status"].as_u64();
        let answer = match (sent.is_null(), status) {
            (false, Some(status)) => Answer::Response {
                status: u16::try_from(status).unwrap(),
                body: body.as_bytes(),
            },
            _ => Answer::NoResponse,
        };
        let result = &case["result"];
        let value = (result["kind"] == "value").then(|| &result["value"]);
        let failed_with = |unauthorized| {
            if status == Some(401) && !sent.is_null() {
                unauthorized
            } else {
                "unavailable"
            }
        };
        match call {
            "listPendingJoinRequests" => match (read_pending(answer), value) {
                (Pending::Listed(ours), Some(theirs)) => {
                    let theirs: Vec<_> = theirs.as_array().unwrap().iter().map(listed).collect();
                    let ours: Vec<_> = ours
                        .into_iter()
                        .map(|mut item| {
                            if item.expires_ms.take().is_some() {
                                assert_eq!(name, "list_extra_members");
                            }
                            item
                        })
                        .collect();
                    assert_eq!(ours, theirs, "{name}");
                }
                (Pending::Unauthorized, None) => {
                    assert_eq!(failed_with("unauthorized"), "unauthorized", "{name}")
                }
                (Pending::Unavailable, None) => {
                    assert_eq!(failed_with("unavailable"), "unavailable", "{name}")
                }
                (ours, _) => panic!("{name}: {ours:?} against {result}"),
            },
            "getJoinRequest" => match (read_request(answer), value) {
                (Requested::Found(ours), Some(theirs)) => {
                    let mut request = ours.request.clone();
                    request.expires_ms = None;
                    assert_eq!(request, listed(theirs), "{name}");
                    assert_eq!(
                        ours.envelope,
                        standard_bytes(theirs["envelope"].as_str().unwrap()),
                        "{name}"
                    );
                    assert_eq!(
                        ours.resolved_by.as_deref(),
                        theirs["resolved_by"].as_str(),
                        "{name}"
                    );
                    let latch = serde_json::from_str::<Value>(body).unwrap()["operation_cancelled"]
                        .as_bool();
                    assert_eq!(ours.operation_cancelled, latch, "{name}");
                }
                (Requested::Missing, None) => assert_eq!(status, Some(404), "{name}"),
                (Requested::Unauthorized, None) => {
                    assert_eq!(failed_with("unauthorized"), "unauthorized", "{name}")
                }
                (Requested::Unavailable, None) => {
                    assert_ne!(status, Some(404), "{name}");
                    assert_eq!(failed_with("unavailable"), "unavailable", "{name}")
                }
                (ours, _) => panic!("{name}: {ours:?} against {result}"),
            },
            _ => {
                let theirs = if sent.is_null() {
                    Resolved::Unavailable
                } else {
                    expected_resolution(status, body, result)
                };
                assert_eq!(read_resolved(answer), theirs, "{name}");
            }
        }
    }
    assert_eq!(posts, 17);
    assert_eq!(differences, ["get_id_with_slash"]);
}

#[test]
fn the_operation_carries_its_exact_input_and_its_receipt_is_read_strictly() {
    let operation = OperationId::parse(&OP.to_uppercase()).unwrap();
    let sent = super::operation(operation, &[7; 32], "Büro \"Mac\"", "macos", true);
    assert_eq!(sent.method, Method::Put);
    assert_eq!(sent.path, format!("/keys/v1/join-operations/{OP}"));
    let Some(Body::Json(body)) = &sent.body else {
        panic!()
    };
    assert_eq!(
        serde_json::from_slice::<Value>(body).unwrap(),
        serde_json::json!({
            "requesting_public_key": standard().encode([7; 32]),
            "name": "Büro \"Mac\"",
            "platform": "macos",
            "cancel": true,
        })
    );
    let answer = |status, body: &'static str| {
        read_operation(Answer::Response {
            status,
            body: body.as_bytes(),
        })
    };
    // The example of the S1 contract.
    assert_eq!(
        answer(
            200,
            r#"{"operation_id":"032169a1-118a-4cd9-987e-954bfab287e9","request_id":"server-assigned-id","cancelled":false}"#
        ),
        OperationAnswer::Receipt {
            operation: OperationId::parse(OP).unwrap(),
            request_id: "server-assigned-id".into(),
            cancelled: false,
        }
    );
    for body in [
        r#"{"operation_id":"032169A1-118A-4CD9-987E-954BFAB287E9","request_id":"r","cancelled":false}"#,
        r#"{"operation_id":"032169a1-118a-4cd9-987e-954bfab287e9","request_id":"a/b","cancelled":false}"#,
        r#"{"operation_id":"032169a1-118a-4cd9-987e-954bfab287e9","request_id":"r"}"#,
        r#"{"operation_id":"032169a1-118a-4cd9-987e-954bfab287e9","cancelled":true}"#,
        "[]",
        "",
    ] {
        assert_eq!(answer(200, body), OperationAnswer::Unavailable, "{body}");
    }
    assert_eq!(
        answer(409, r#"{"code":"join_operation_conflict","message":"m"}"#),
        OperationAnswer::Conflict
    );
    assert_eq!(
        answer(409, r#"{"code":"join_not_pending","message":"m"}"#),
        OperationAnswer::Unavailable
    );
    assert_eq!(answer(429, ""), OperationAnswer::TooManyPending);
    assert_eq!(answer(401, ""), OperationAnswer::Unauthorized);
    for status in [400, 403, 404, 500, 503] {
        assert_eq!(
            answer(status, "{}"),
            OperationAnswer::Unavailable,
            "{status}"
        );
    }
    assert_eq!(
        read_operation(Answer::NoResponse),
        OperationAnswer::Unavailable
    );
}

#[test]
fn a_request_waits_until_its_named_expiry_or_for_the_fixed_time() {
    let mut item = JoinRequest {
        request_id: "r".into(),
        public_key: vec![1; 32],
        name: "Mac".into(),
        platform: "macos".into(),
        status: "pending".into(),
        created_ms: 1_000,
        expires_ms: None,
    };
    assert_eq!(item.deadline_ms(), 1_000 + 900_000);
    item.expires_ms = Some(5_000);
    assert_eq!(item.deadline_ms(), 5_000);
    for bad in ["", "a/b", "a b", &"a".repeat(129)] {
        assert!(!valid_request_id(bad), "{bad:?}");
        assert_eq!(request(bad), None);
        assert_eq!(deny(bad), None);
    }
    assert_eq!(approve("r", &[], "device-0001", None), None);
    assert_eq!(approve("r", &[1], "bad id", None), None);
}
