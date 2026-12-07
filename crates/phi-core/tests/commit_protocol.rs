use phi_core::wire::{
    DecodeError, MAX_MESSAGE_BYTES,
    commits::{self, Entry, Error, Kind, Outcome, Request},
    updates,
};
use serde_json::Value;

fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|v| format!("{v:02x}")).collect()
}
fn fixture() -> Value {
    serde_json::from_str(include_str!("../../../compatibility/commit-protocol.json")).unwrap()
}
fn kind(name: &str) -> Kind {
    match name {
        "phi-settings" => Kind::Settings,
        "phi-space" => Kind::Space,
        "phi-bookmark" => Kind::Bookmark,
        "phi-pin" => Kind::Pin,
        "phi-urlrule" => Kind::UrlRule,
        "phi-profile" => Kind::Profile,
        _ => panic!("bad fixture"),
    }
}
fn entry<'a>(tag: &'a str, specifics: &'a [u8]) -> Entry<'a> {
    Entry {
        kind: Kind::Bookmark,
        tag,
        server_id: None,
        base_version: 0,
        specifics: Some(specifics),
        deleted: false,
    }
}
fn request() -> Request {
    Request::new(
        &[entry("one", &commits::specifics(b"sealed").unwrap())],
        "birthday",
        "device",
    )
    .unwrap()
}

// Synthetic adversarial frames, separate from the production codec. Native
// request/response parity below uses the independently executed Swift fixture.
fn varint(mut n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    while n >= 128 {
        out.push(n as u8 | 128);
        n >>= 7;
    }
    out.push(n as u8);
    out
}
fn integer(number: u32, n: u64) -> Vec<u8> {
    [varint(u64::from(number) << 3), varint(n)].concat()
}
fn bytes(number: u32, value: &[u8]) -> Vec<u8> {
    [
        varint((u64::from(number) << 3) | 2),
        varint(value.len() as u64),
        value.to_vec(),
    ]
    .concat()
}
fn group(value: &[u8]) -> Vec<u8> {
    [vec![11], value.to_vec(), vec![12]].concat()
}
fn reply(code: u64, id: &str, version: i64) -> Vec<u8> {
    group(
        &[
            integer(2, code),
            bytes(3, id.as_bytes()),
            integer(6, version as u64),
        ]
        .concat(),
    )
}
fn response(replies: &[u8]) -> Vec<u8> {
    [bytes(1, replies), integer(4, 0), bytes(6, b"birthday")].concat()
}

#[test]
fn all_six_kinds_create_update_delete_and_mixed_batch_match_native_bytes() {
    for case in fixture()["cases"].as_array().unwrap() {
        let rows = case["entries"].as_array().unwrap();
        let specifics: Vec<_> = rows
            .iter()
            .map(|row| {
                row["ciphertext"]
                    .as_str()
                    .map(|v| commits::specifics(&unhex(v)).unwrap())
            })
            .collect();
        let entries: Vec<_> = rows
            .iter()
            .zip(&specifics)
            .map(|(row, specifics)| Entry {
                kind: kind(row["name"].as_str().unwrap()),
                tag: row["tag"].as_str().unwrap(),
                server_id: row["id"].as_str(),
                base_version: row["version"].as_i64().unwrap(),
                specifics: specifics.as_deref(),
                deleted: row["deleted"].as_bool().unwrap(),
            })
            .collect();
        let request = Request::new(&entries, "fixture-birthday", "fixture-device").unwrap();
        assert_eq!(hex(request.body()), case["request"], "{}", case["case"]);
        let restored = Request::restore(&unhex(case["request"].as_str().unwrap())).unwrap();
        assert_eq!(restored.body(), request.body());
        assert_eq!(restored.entries(), request.entries());
        assert_eq!(restored.birthday(), "fixture-birthday");
        assert_eq!(restored.cache_guid(), "fixture-device");
        let outcomes = request
            .decode_response(&unhex(case["response"].as_str().unwrap()))
            .unwrap();
        assert_eq!(
            restored.decode_response(&unhex(case["response"].as_str().unwrap())),
            Ok(outcomes.clone())
        );
        for (outcome, expected) in outcomes.iter().zip(case["results"].as_array().unwrap()) {
            let code = match outcome {
                Outcome::Accepted(identity) => {
                    assert_eq!(identity.id, expected["id"]);
                    assert_eq!(identity.version, expected["version"].as_i64().unwrap());
                    1
                }
                Outcome::Conflict { id, version } => {
                    assert_eq!(id.as_deref(), expected["id"].as_str());
                    assert_eq!(*version, expected["version"].as_i64());
                    2
                }
                Outcome::Retry => 3,
                Outcome::InvalidMessage => 4,
                Outcome::OverQuota => 5,
                Outcome::TransientError => 6,
            };
            assert_eq!(code, expected["code"].as_u64().unwrap());
        }
    }
}

#[test]
fn exact_specifics_keep_unknown_fields_groups_order_and_duplicate_message_fragments() {
    // Out-of-order fields, an overlong varint, unknown group, and two Phi
    // message fragments. Decode/re-encode would destroy this exact envelope.
    let raw = [
        vec![0x98, 0x06, 0x81, 0],
        group(&integer(2, 7)),
        bytes(2000, &bytes(1, b"sealed")),
        bytes(2000, &integer(9, 1)),
    ]
    .concat();
    let request = Request::new(&[entry("one", &raw)], "birthday", "device").unwrap();
    let encoded_field = bytes(21, &raw);
    let restored = Request::restore(request.body()).unwrap();
    assert_eq!(
        restored.entries()[0].specifics.as_deref(),
        Some(raw.as_slice())
    );
    assert!(
        request
            .body()
            .windows(encoded_field.len())
            .any(|w| w == encoded_field)
    );
    let before = request.body().to_vec();
    assert!(request.decode_response(&response(&[])).is_err());
    assert_eq!(request.body(), before);
    assert!(
        request
            .decode_response(&response(&reply(1, "assigned", 1)))
            .is_ok()
    );
    assert_eq!(request.body(), before);
}

#[test]
fn journal_restore_refuses_semantically_equivalent_changed_outer_bytes() {
    let original = request();
    let body = original.body();
    // Unknown outer field, duplicate birthday, omitted explicit zero/empty,
    // reordered fields, overlong default varint, and every truncation. None
    // may silently become a different request under the journal's old digest.
    let mutations = [
        [body, &integer(100, 7)].concat(),
        [body, &bytes(7, b"birthday")].concat(),
        body[2..].to_vec(),
        [&body[2..], &body[..2]].concat(),
        [&[0x0a, 0x80, 0][..], &body[2..]].concat(),
    ];
    for mutation in mutations {
        assert!(Request::restore(&mutation).is_err());
    }
    for end in 0..body.len() {
        assert!(Request::restore(&body[..end]).is_err());
    }
}

#[test]
fn specifics_preserve_known_numbers_with_unknown_wire_types() {
    let raw = [
        integer(2000, 9),
        bytes(2000, &[integer(1, 7), bytes(1, b"sealed")].concat()),
    ]
    .concat();
    let request = Request::new(&[entry("one", &raw)], "birthday", "device").unwrap();
    let field = bytes(21, &raw);
    assert!(
        request
            .body()
            .windows(field.len())
            .any(|bytes| bytes == field)
    );
    assert!(Request::new(&[entry("one", &integer(2000, 9))], "birthday", "device").is_err());
}

#[test]
fn invalid_inputs_never_construct_a_publishable_request() {
    let raw = commits::specifics(b"sealed").unwrap();
    assert_eq!(
        Request::new(&[], "b", "d").unwrap_err(),
        Error::InvalidRequest
    );
    for (birthday, device) in [("", "d"), ("b", "")] {
        assert!(Request::new(&[entry("one", &raw)], birthday, device).is_err());
    }
    for input in [
        Entry {
            tag: "",
            ..entry("one", &raw)
        },
        Entry {
            base_version: -1,
            ..entry("one", &raw)
        },
        Entry {
            base_version: 1,
            ..entry("one", &raw)
        },
        Entry {
            server_id: Some(""),
            ..entry("one", &raw)
        },
        Entry {
            specifics: None,
            ..entry("one", &raw)
        },
        Entry {
            deleted: true,
            ..entry("one", &raw)
        },
        Entry {
            deleted: true,
            specifics: None,
            ..entry("one", &raw)
        },
        Entry {
            specifics: Some(&[]),
            ..entry("one", &raw)
        },
    ] {
        assert_eq!(
            Request::new(&[input], "b", "d").unwrap_err(),
            Error::InvalidRequest
        );
    }
    assert!(Request::new(&[entry("same", &raw), entry("same", &raw)], "b", "d").is_err());
    let rows: Vec<_> = ["a", "b"]
        .into_iter()
        .map(|tag| Entry {
            server_id: Some("same"),
            base_version: 1,
            ..entry(tag, &raw)
        })
        .collect();
    assert!(Request::new(&rows, "b", "d").is_err());
    let rows: Vec<_> = (0..26).map(|_| entry("same", &raw)).collect();
    assert!(Request::new(&rows, "b", "d").is_err());
}

#[test]
fn request_and_response_allocations_are_bounded() {
    let large = vec![0; MAX_MESSAGE_BYTES];
    assert_eq!(
        commits::specifics(&large),
        Err(Error::Decode(DecodeError::TooLarge))
    );
    assert_eq!(
        Request::new(&[entry("one", &large)], "b", "d").unwrap_err(),
        Error::Decode(DecodeError::TooLarge)
    );
    assert_eq!(
        request().decode_response(&vec![0; MAX_MESSAGE_BYTES + 1]),
        Err(Error::Decode(DecodeError::TooLarge))
    );
    assert_eq!(
        request().decode_response(&response(&reply(1, "assigned", 1).repeat(26))),
        Err(Error::MalformedResponse)
    );
}

#[test]
fn partial_extra_or_invalid_final_reply_never_acknowledges_a_prefix() {
    let raw = commits::specifics(b"sealed").unwrap();
    let request =
        Request::new(&[entry("a", &raw), entry("b", &raw)], "birthday", "device").unwrap();
    for replies in [
        vec![],
        reply(1, "a", 1),
        [reply(1, "a", 1), reply(1, "b", 2), reply(1, "c", 3)].concat(),
        [reply(1, "a", 1), reply(1, "", 2)].concat(),
        [reply(1, "a", 1), reply(99, "b", 2)].concat(),
        [reply(1, "a", 1), group(&[])].concat(),
    ] {
        assert_eq!(
            request.decode_response(&response(&replies)),
            Err(Error::MalformedResponse)
        );
    }
    assert!(
        request
            .decode_response(&response(&[reply(1, "a", 1), reply(6, "", 0)].concat()))
            .is_ok()
    );
}

#[test]
fn mismatched_or_duplicate_server_bindings_fail_the_entire_batch() {
    let raw = commits::specifics(b"sealed").unwrap();
    let request = Request::new(
        &[
            Entry {
                server_id: Some("old-a"),
                base_version: 3,
                ..entry("a", &raw)
            },
            Entry {
                server_id: Some("old-b"),
                base_version: 4,
                ..entry("b", &raw)
            },
        ],
        "birthday",
        "device",
    )
    .unwrap();
    for replies in [
        [reply(1, "old-b", 5), reply(1, "old-a", 6)].concat(),
        [reply(1, "new-a", 5), reply(1, "new-a", 6)].concat(),
        [reply(1, "new-a", 5), reply(2, "new-a", 6)].concat(),
    ] {
        assert_eq!(
            request.decode_response(&response(&replies)),
            Err(Error::MalformedResponse)
        );
    }
    assert!(
        request
            .decode_response(&response(
                &[reply(1, "new-a", 5), reply(1, "new-b", 6)].concat()
            ))
            .is_ok()
    );
}

#[test]
fn success_requires_present_nonempty_identity_and_positive_monotonic_version() {
    let raw = commits::specifics(b"sealed").unwrap();
    let request = Request::new(
        &[Entry {
            server_id: Some("old"),
            base_version: 8,
            ..entry("a", &raw)
        }],
        "birthday",
        "device",
    )
    .unwrap();
    for bytes in [
        reply(1, "id", -1),
        reply(1, "id", 0),
        reply(1, "id", 7),
        reply(1, "", 9),
        group(&integer(2, 1)),
        group(&[integer(2, 1), bytes(3, b"id")].concat()),
    ] {
        assert_eq!(
            request.decode_response(&response(&bytes)),
            Err(Error::MalformedResponse)
        );
    }
    assert!(
        request
            .decode_response(&response(&reply(1, "old", 8)))
            .is_ok()
    );
}

#[test]
fn conflict_preserves_partial_identity_and_monotonic_version_without_acknowledging() {
    let raw = commits::specifics(b"sealed").unwrap();
    let request = Request::new(
        &[Entry {
            server_id: Some("old"),
            base_version: 8,
            ..entry("a", &raw)
        }],
        "birthday",
        "device",
    )
    .unwrap();
    for (reply, id, version) in [
        (reply(2, "id", -1), Some("id"), None),
        (reply(2, "id", 7), Some("id"), None),
        (reply(2, "", 9), None, Some(9)),
        (group(&integer(2, 2)), None, None),
        (
            group(&[integer(2, 2), bytes(3, b"id")].concat()),
            Some("id"),
            None,
        ),
    ] {
        assert_eq!(
            request.decode_response(&response(&reply)),
            Ok(vec![Outcome::Conflict {
                id: id.map(str::to_owned),
                version
            }])
        );
    }
    assert_eq!(
        request.decode_response(&response(&reply(2, "id", 9))),
        Ok(vec![Outcome::Conflict {
            id: Some("id".into()),
            version: Some(9)
        }])
    );
}

#[test]
fn missing_bodies_birthdays_and_error_envelopes_are_not_success() {
    let request = request();
    for bytes in [
        vec![],
        bytes(6, b"birthday"),
        bytes(1, &reply(1, "id", 1)),
        [bytes(1, &reply(1, "id", 1)), bytes(6, b"")].concat(),
    ] {
        assert_eq!(
            request.decode_response(&bytes),
            Err(Error::MalformedResponse)
        );
    }
    assert_eq!(
        request.decode_response(&integer(4, 2)),
        Err(Error::ReconfigurationRequired)
    );
    assert_eq!(
        request.decode_response(&integer(4, 99)),
        Err(Error::Server(99))
    );
    assert_eq!(
        request.decode_response(&bytes(13, &[])),
        Err(Error::Server(100))
    );
    assert_eq!(
        request.decode_response(&bytes(13, &integer(1, 2))),
        Err(Error::ReconfigurationRequired)
    );
    assert_eq!(
        request.decode_response(&[bytes(1, &reply(1, "id", 1)), bytes(6, b"changed")].concat()),
        Err(Error::ReconfigurationRequired)
    );
}

#[test]
fn duplicate_known_fields_wrong_wire_types_and_malformed_groups_fail_closed() {
    let request = request();
    for extra in [bytes(1, &[]), bytes(6, b"birthday"), integer(4, 0)] {
        assert_eq!(
            request.decode_response(&[response(&reply(1, "id", 1)), extra].concat()),
            Err(Error::MalformedResponse)
        );
    }
    for extra in [integer(2, 1), bytes(3, b"id"), integer(6, 1)] {
        let fields = [integer(2, 1), bytes(3, b"id"), integer(6, 1), extra].concat();
        assert_eq!(
            request.decode_response(&response(&group(&fields))),
            Err(Error::MalformedResponse)
        );
    }
    for raw in [
        vec![11, 20],
        vec![11],
        vec![12],
        bytes(1, &integer(2, 1)),
        group(&bytes(2, b"wrong")),
    ] {
        assert!(matches!(
            request.decode_response(&response(&raw)),
            Err(Error::Decode(_))
        ));
    }
}

#[test]
fn unknown_groups_are_accepted_but_depth_is_bounded() {
    let good = reply(1, "id", 1);
    let unknown_group = [vec![0x4b], integer(1, 42), vec![0x4c]];
    let raw = response(&[good.clone(), unknown_group.concat()].concat());
    assert!(request().decode_response(&raw).is_ok());
    let deep = [vec![0x4b; 65], vec![0x4c; 65]].concat();
    assert_eq!(
        request().decode_response(&response(&[good, deep].concat())),
        Err(Error::Decode(DecodeError::GroupDepth))
    );
}

#[test]
fn every_truncated_native_response_is_atomic() {
    let case = &fixture()["cases"][0];
    let raw = commits::specifics(&unhex("00112280ff")).unwrap();
    let request = Request::new(
        &[Entry {
            kind: Kind::Settings,
            ..entry("tag-phi-settings", &raw)
        }],
        "fixture-birthday",
        "fixture-device",
    )
    .unwrap();
    let response = unhex(case["response"].as_str().unwrap());
    for length in 0..response.len() {
        assert!(
            request.decode_response(&response[..length]).is_err(),
            "length {length}"
        );
    }
}

#[test]
fn pull_retains_the_original_envelope_for_unreadable_unknown_and_tombstone_entries() {
    for body in [
        [
            bytes(1, b"id"),
            integer(4, 7),
            bytes(21, &bytes(2000, &bytes(1, b"sealed"))),
            bytes(23, b"tag"),
            group(&integer(2, 42)),
        ]
        .concat(),
        [
            bytes(1, b"id"),
            integer(4, 8),
            bytes(21, &bytes(2001, b"future")),
            integer(18, 1),
        ]
        .concat(),
    ] {
        let raw = [bytes(2, &bytes(1, &body)), bytes(6, b"birthday")].concat();
        let page = updates::decode_response(&raw, b"opaque-marker").unwrap();
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].raw, body);
        assert_eq!(page.marker, b"opaque-marker");
    }
}
