use super::*;
use serde_json::Value;

/// The status that the reviewed Mac client's error names, read as the
/// service writes it.
fn status_of(value: &Value) -> Option<Status> {
    value.as_str().and_then(Status::read)
}

#[test]
fn requests_and_readings_follow_the_reviewed_mac_client() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../compatibility/reset-request-http.json"
    ))
    .unwrap();
    assert_eq!(fixture["format"], 1);
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 64);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let call = case["call"].as_str().unwrap();
        let arguments = &case["arguments"];
        let operation = || OperationId::parse(arguments["operation"].as_str().unwrap()).unwrap();
        let request = match call {
            "getPendingResetRequest" => pending(),
            "getResetRequest" => request(operation()),
            "denyResetRequest" => deny(operation(), arguments["device"].as_str().unwrap()),
            other => panic!("{other}"),
        };
        let sent = &case["request"];
        if !sent.is_null() {
            let method = match request.method {
                Method::Get => "GET",
                Method::Post => "POST",
                Method::Put | Method::Patch => panic!("{name}"),
            };
            assert_eq!(sent["method"], method, "{name}");
            assert_eq!(sent["path"], request.path.as_str(), "{name}");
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
        let kind = result["kind"].as_str().unwrap();
        let value = (kind == "value").then(|| &result["value"]);
        // A failed request of the Mac client: a 401 is named here, a 404
        // without a code is a missing route, and the rest is unknown.
        let route_missing = status == Some(404) && !body.contains("\"code\"") && !sent.is_null();
        let unauthorized = status == Some(401) && !sent.is_null();
        match call {
            "getPendingResetRequest" => match (read_pending(answer), value) {
                (Pending::Found(ours), Some(theirs)) if !theirs.is_null() => {
                    assert_eq!(
                        ours.operation,
                        OperationId::parse(theirs["operation_id"].as_str().unwrap()).unwrap(),
                        "{name}"
                    );
                    assert_eq!(ours.device_key_id, theirs["device_key_id"], "{name}");
                    assert_eq!(
                        ours.public_key,
                        standard().decode(theirs["key"].as_str().unwrap()).unwrap(),
                        "{name}"
                    );
                    assert_eq!(ours.name, theirs["name"], "{name}");
                    assert_eq!(ours.platform, theirs["platform"], "{name}");
                    assert_eq!(
                        Some(ours.created_ms),
                        theirs["created_ms"].as_i64(),
                        "{name}"
                    );
                    assert_eq!(
                        Some(ours.execute_after_ms),
                        theirs["execute_after_ms"].as_i64(),
                        "{name}"
                    );
                    assert_eq!(ours.join_request_id, theirs["join_request_id"], "{name}");
                }
                (Pending::None, Some(Value::Null)) => {}
                (Pending::RouteMissing, None) => assert!(route_missing, "{name}"),
                (Pending::Unauthorized, None) => assert!(unauthorized, "{name}"),
                (Pending::Unavailable, None) => {
                    assert!(!route_missing && !unauthorized, "{name}")
                }
                (ours, _) => panic!("{name}: {ours:?} against {result}"),
            },
            "getResetRequest" => match (read_request(answer), value) {
                (
                    Requested::Found {
                        status,
                        execute_after_ms,
                        join_request_id,
                    },
                    Some(theirs),
                ) => {
                    assert_eq!(Some(status), status_of(&theirs["status"]), "{name}");
                    assert_eq!(
                        Some(execute_after_ms),
                        theirs["execute_after_ms"].as_i64(),
                        "{name}"
                    );
                    assert_eq!(join_request_id, theirs["join_request_id"], "{name}");
                }
                (Requested::Missing, None) => assert_eq!(result["error"], "notFound", "{name}"),
                (Requested::RouteMissing, None) => assert!(route_missing, "{name}"),
                (Requested::Unauthorized, None) => assert!(unauthorized, "{name}"),
                (Requested::Unavailable, None) => {
                    assert!(!route_missing && !unauthorized, "{name}");
                    assert_ne!(result["error"], "notFound", "{name}");
                }
                (ours, _) => panic!("{name}: {ours:?} against {result}"),
            },
            _ => {
                let theirs = match (kind, result["error"].as_str()) {
                    _ if sent.is_null() => Declined::Unavailable,
                    ("value", _) => Declined::Declined,
                    ("reset", Some("notPending")) => {
                        Declined::NotPending(status_of(&result["status"]))
                    }
                    ("reset", Some("notEnrolled")) => Declined::NotEnrolled,
                    ("reset", Some("notFound")) => Declined::Missing,
                    _ if route_missing => Declined::RouteMissing,
                    _ if unauthorized => Declined::Unauthorized,
                    _ => Declined::Unavailable,
                };
                assert_eq!(read_deny(answer), theirs, "{name}");
            }
        }
    }
}

/// The activity that the reviewed Mac client's error carries.
fn activity_of(result: &Value) -> Activity {
    Activity {
        last_active_ms: result["last_active_ms"].as_i64(),
        device_name: result["device_name"].as_str().map(str::to_owned),
    }
}

#[test]
fn the_asking_side_follows_the_reviewed_mac_client() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../compatibility/reset-request-requester-http.json"
    ))
    .unwrap();
    assert_eq!(fixture["format"], 1);
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 99);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let call = case["call"].as_str().unwrap();
        let arguments = &case["arguments"];
        let operation = OperationId::parse(arguments["operation"].as_str().unwrap()).unwrap();
        let device = arguments["device"].as_str().unwrap();
        let request = match call {
            "putResetRequest" => put(
                operation,
                device,
                &standard()
                    .decode(arguments["key"].as_str().unwrap())
                    .unwrap(),
                arguments["label"].as_str().unwrap(),
                arguments["platform"].as_str().unwrap(),
            ),
            "cancelResetRequest" => cancel(operation, device),
            "executeResetRequest" => execute(operation, device),
            other => panic!("{other}"),
        };
        let sent = &case["request"];
        if !sent.is_null() {
            let method = match request.method {
                Method::Put => "PUT",
                Method::Post => "POST",
                Method::Get | Method::Patch => panic!("{name}"),
            };
            assert_eq!(sent["method"], method, "{name}");
            assert_eq!(sent["path"], request.path.as_str(), "{name}");
            let Some(Body::Json(body)) = &request.body else {
                panic!("{name}")
            };
            assert_eq!(sent["content_type"], "application/json", "{name}");
            assert_eq!(
                serde_json::from_slice::<Value>(body).unwrap(),
                sent["body"],
                "{name}"
            );
            assert_eq!(sent["ignores_cache"], false, "{name}");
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
        let kind = result["kind"].as_str().unwrap();
        let error = result["error"].as_str();
        // A failed request of the Mac client: a 401 is named here, a 404
        // without a code is a missing route, and the rest is unknown.
        let route_missing = status == Some(404) && !body.contains("\"code\"") && !sent.is_null();
        let unauthorized = status == Some(401) && !sent.is_null();
        match call {
            "putResetRequest" => {
                let theirs = match (kind, error) {
                    _ if sent.is_null() => Created::Unavailable,
                    ("value", _) => {
                        let value = &result["value"];
                        match status_of(&value["status"]) {
                            // A status that the service does not write, and a
                            // request without its join row, are unreadable here.
                            Some(status) if value["join_request_id"] != "" => Created::Found {
                                status,
                                execute_after_ms: value["execute_after_ms"].as_i64().unwrap(),
                                join_request_id: value["join_request_id"]
                                    .as_str()
                                    .unwrap()
                                    .to_owned(),
                            },
                            _ => Created::Unavailable,
                        }
                    }
                    ("reset", Some("staleAuthentication")) => Created::StaleAuthentication,
                    ("reset", Some("accountNotFound")) => Created::AccountNotFound,
                    ("reset", Some("deviceKnown")) => Created::DeviceKnown,
                    ("reset", Some("requestExists")) => Created::RequestExists {
                        execute_after_ms: result["execute_after_ms"].as_i64(),
                    },
                    ("reset", Some("devicesActive")) => Created::DevicesActive(activity_of(result)),
                    ("reset", Some("conflict")) => Created::Conflict,
                    _ if route_missing => Created::RouteMissing,
                    _ if unauthorized => Created::Unauthorized,
                    _ => Created::Unavailable,
                };
                assert_eq!(read_put(answer), theirs, "{name}");
            }
            "cancelResetRequest" => {
                let theirs = match (kind, error) {
                    _ if sent.is_null() => Withdrawn::Unavailable,
                    ("value", _) => Withdrawn::Withdrawn,
                    ("reset", Some("notPending")) => {
                        Withdrawn::NotPending(status_of(&result["status"]))
                    }
                    ("reset", Some("notRequester")) => Withdrawn::NotRequester,
                    ("reset", Some("notFound")) => Withdrawn::Missing,
                    _ if route_missing => Withdrawn::RouteMissing,
                    _ if unauthorized => Withdrawn::Unauthorized,
                    _ => Withdrawn::Unavailable,
                };
                assert_eq!(read_cancel(answer), theirs, "{name}");
            }
            _ => {
                let theirs = match (kind, error) {
                    _ if sent.is_null() => Executed::Unavailable,
                    ("value", _) => Executed::Executed,
                    ("reset", Some("tooEarly")) => Executed::TooEarly {
                        execute_after_ms: result["execute_after_ms"].as_i64(),
                    },
                    ("reset", Some("devicesActive")) => {
                        Executed::DevicesActive(activity_of(result))
                    }
                    ("reset", Some("notPending")) => {
                        Executed::NotPending(status_of(&result["status"]))
                    }
                    ("reset", Some("notRequester")) => Executed::NotRequester,
                    ("reset", Some("notFound")) => Executed::Missing,
                    _ if route_missing => Executed::RouteMissing,
                    _ if unauthorized => Executed::Unauthorized,
                    _ => Executed::Unavailable,
                };
                assert_eq!(read_execute(answer), theirs, "{name}");
            }
        }
    }
}

#[test]
fn a_decline_names_the_operation_in_lower_case_and_this_device() {
    let operation = OperationId::parse("3C9D2E7A-5B1F-4A8E-9C3D-7E6F5A4B3C2D").unwrap();
    let request = deny(operation, "device");
    assert_eq!(
        request.path,
        "/keys/v1/reset-requests/3c9d2e7a-5b1f-4a8e-9c3d-7e6f5a4b3c2d/deny"
    );
    let Some(Body::Json(body)) = request.body else {
        panic!()
    };
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        serde_json::json!({"device_key_id": "device"})
    );
}
