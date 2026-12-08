//! The key state requests and readings against
//! `compatibility/key-state-http.json`: what the Mac client of the development
//! line reviewed at `3d5863f2` sends and how it reads each answer
//! (`scripts/check_key_state_http_reference.py`).
use super::super::{
    http::{
        self, Account, AccountCreated, Answer, Body, BoundWritten, DomainKeyStates, Envelope,
        EnvelopeWritten, Method, Registered, Written,
    },
    join::{self, Requested, Resolved},
};
use super::*;
use base64::Engine;
use serde_json::Value;

fn standard(text: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .unwrap()
}

fn id(value: &Value) -> Option<KeyStateId> {
    value.as_str().and_then(KeyStateId::new)
}

#[test]
fn key_state_requests_and_readings_follow_the_reviewed_mac_client() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../compatibility/key-state-http.json"
    ))
    .unwrap();
    assert_eq!(fixture["format"], 1);
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 89);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let call = case["call"].as_str().unwrap();
        let arguments = &case["arguments"];
        let argument = |key: &str| arguments[key].as_str();
        let state = argument("state").map(|text| KeyStateId::new(text).unwrap());
        let request = match call {
            "putAccount" => Some(http::put_account(
                &standard(argument("salt").unwrap()),
                &standard(argument("recovery").unwrap()),
            )),
            "postDevice" => http::register_device(
                argument("device").unwrap(),
                &standard(argument("key").unwrap()),
                argument("label").unwrap(),
                argument("platform").unwrap(),
                argument("envelope").map(standard).as_deref(),
                state.as_ref(),
            ),
            "putDeviceEnvelope" => http::put_device_envelope(
                argument("device").unwrap(),
                &standard(argument("envelope").unwrap()),
                state.as_ref(),
            ),
            "approveJoinRequest" => join::approve(
                argument("id").unwrap(),
                &standard(argument("envelope").unwrap()),
                argument("device").unwrap(),
                state.as_ref(),
            ),
            "putDomainKey" => Some(http::put_domain_key(&standard(
                argument("envelope").unwrap(),
            ))),
            "putBoundDomainKey" => http::put_bound_domain_key(
                state.as_ref().unwrap(),
                &standard(argument("envelope").unwrap()),
            ),
            _ => None,
        };
        let sent = &case["request"];
        if let Some(request) = &request {
            let method = match request.method {
                Method::Get => "GET",
                Method::Put => "PUT",
                Method::Post => "POST",
                Method::Patch => "PATCH",
            };
            assert_eq!(sent["method"], method, "{name}");
            assert_eq!(sent["path"], request.path.as_str(), "{name}");
            match &request.body {
                Some(Body::Json(body)) => assert_eq!(
                    serde_json::from_slice::<Value>(body).unwrap(),
                    sent["body"],
                    "{name}"
                ),
                _ => panic!("{name}: a write of the key service has a JSON body"),
            }
        }
        let body = case["body"].as_str().unwrap().as_bytes();
        let answer = match case["status"].as_u64() {
            Some(status) => Answer::Response {
                status: u16::try_from(status).unwrap(),
                body,
            },
            None => Answer::NoResponse,
        };
        let result = &case["result"];
        let kind = result["kind"].as_str().unwrap();
        let value = &result["value"];
        let changed = kind == "key_state_changed";
        match call {
            "putAccount" => {
                let expected = match value.get("created") {
                    Some(Value::Bool(true)) => AccountCreated::Created,
                    Some(Value::Bool(false)) => AccountCreated::AlreadyExists,
                    _ => AccountCreated::Unavailable,
                };
                assert_eq!(http::read_put_account(answer), expected, "{name}");
                assert_eq!(
                    http::read_put_account_key_state(answer),
                    id(&value["key_state_id"]),
                    "{name}"
                );
            }
            "getAccount" => {
                let (read, state) = http::read_account_named(answer);
                match (kind, value) {
                    ("value", Value::Null) => assert_eq!(read, Account::Missing, "{name}"),
                    ("value", found) => {
                        let Account::Found(account) = read else {
                            panic!("{name}")
                        };
                        assert_eq!(
                            account.recovery_envelope,
                            standard(found["recovery"].as_str().unwrap()),
                            "{name}"
                        );
                        assert_eq!(state, id(&found["key_state_id"]), "{name}");
                    }
                    _ => assert_eq!((read, state), (Account::Unavailable, None), "{name}"),
                }
            }
            "postDevice" => {
                let expected = match (kind, case["status"].as_u64(), body) {
                    ("value", ..) => Registered::Acknowledged,
                    _ if changed => Registered::KeyStateChanged,
                    // The Mac client knows these as a failed request; the
                    // Store's contract names them (`account-setup-http.json`).
                    (_, Some(409), b) if b.windows(19).any(|w| w == b"public_key_mismatch") => {
                        Registered::PublicKeyMismatch
                    }
                    (_, Some(400), _) => Registered::InvalidRequest,
                    _ => Registered::Unknown,
                };
                assert_eq!(http::read_register_device(answer), expected, "{name}");
            }
            "getDeviceEnvelope" => {
                let (read, state) = http::read_device_envelope_named(answer);
                match (kind, value) {
                    ("value", Value::Null) => assert_eq!(read, Envelope::Missing, "{name}"),
                    ("value", found) => {
                        assert_eq!(
                            read,
                            Envelope::Found(standard(found["envelope"].as_str().unwrap())),
                            "{name}"
                        );
                        assert_eq!(state, id(&found["key_state_id"]), "{name}");
                    }
                    _ => assert_eq!((read, state), (Envelope::Unavailable, None), "{name}"),
                }
            }
            "putDeviceEnvelope" => {
                let expected = match kind {
                    "value" => EnvelopeWritten::Applied,
                    _ if changed => EnvelopeWritten::KeyStateChanged,
                    _ => EnvelopeWritten::Unavailable,
                };
                assert_eq!(http::read_put_device_envelope(answer), expected, "{name}");
            }
            "getJoinRequest" => match (kind, join::read_request(answer)) {
                ("value", Requested::Found(detail)) => {
                    assert_eq!(
                        detail.envelope,
                        standard(value["envelope"].as_str().unwrap())
                    );
                    assert_eq!(
                        detail.granted_key_state,
                        id(&value["granted_key_state_id"]),
                        "{name}"
                    );
                }
                ("decode", read) => assert_eq!(read, Requested::Unavailable, "{name}"),
                (_, read) => panic!("{name}: {read:?}"),
            },
            "approveJoinRequest" => {
                let expected = match kind {
                    "value" => Resolved::Done,
                    _ if changed => Resolved::KeyStateChanged,
                    _ => Resolved::NotPending,
                };
                assert_eq!(join::read_resolved(answer), expected, "{name}");
            }
            "getDomainKey" => {
                let (read, states) = http::read_domain_key_named(answer);
                match (kind, value) {
                    ("value", Value::Null) => assert_eq!(read, Envelope::Missing, "{name}"),
                    ("value", found) => {
                        assert_eq!(
                            read,
                            Envelope::Found(standard(found["envelope"].as_str().unwrap())),
                            "{name}"
                        );
                        assert_eq!(
                            states,
                            DomainKeyStates {
                                key: id(&found["key_state_id"]),
                                account: id(&found["account_key_state_id"]),
                            },
                            "{name}"
                        );
                    }
                    _ => assert_eq!(
                        (read, states),
                        (Envelope::Unavailable, DomainKeyStates::default()),
                        "{name}"
                    ),
                }
            }
            "putDomainKey" => {
                let expected = match value {
                    Value::Bool(true) => Written::Applied,
                    Value::Bool(false) => Written::Conflict,
                    _ => Written::Unavailable,
                };
                assert_eq!(http::read_put_domain_key(answer), expected, "{name}");
            }
            "putBoundDomainKey" => {
                let expected = match (kind, value.as_str()) {
                    ("value", Some("written")) => BoundWritten::Written,
                    ("value", Some("route_missing")) => BoundWritten::RouteMissing,
                    ("value", Some("conflict")) => BoundWritten::Conflict,
                    _ if changed => BoundWritten::KeyStateChanged,
                    _ => BoundWritten::Unavailable,
                };
                assert_eq!(http::read_put_bound_domain_key(answer), expected, "{name}");
            }
            other => panic!("{other}"),
        }
    }
}

#[test]
fn a_key_state_reads_as_the_mac_client_reads_it_and_is_never_printed() {
    assert_eq!(KeyStateId::new(""), None);
    let id = KeyStateId::new("0e5c8a52-4b1d-4c7e-9a3f-2d6b8c1e7f40").unwrap();
    assert_eq!(format!("{id:?}"), "KeyStateId(..)");
    assert!(changed(409, br#"{"code":"key_state_changed"}"#));
    assert!(!changed(409, br#"{"code":"already_exists"}"#));
    assert!(!changed(400, br#"{"code":"key_state_changed"}"#));
    // The conditional create builds no path from an id that is no canonical
    // lowercase UUID (the service refuses one with 400).
    for text in [
        "0E5C8A52-4B1D-4C7E-9A3F-2D6B8C1E7F40",
        "a/b",
        "0e5c8a52-4b1d-4c7e-9a3f-2d6b8c1e7f4",
    ] {
        assert_eq!(
            http::put_bound_domain_key(&KeyStateId::new(text).unwrap(), b"key"),
            None,
            "{text}"
        );
    }
}
