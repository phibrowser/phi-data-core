use phi_core::{
    keys::SymmetricKey,
    pairing::preview::{Error, Limits, Preview, Scan},
    wire::updates,
};
use serde_json::{Value, json};

fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}
fn hex(v: &[u8]) -> String {
    v.iter().map(|b| format!("{b:02x}")).collect()
}
fn fixture() -> Value {
    serde_json::from_str(include_str!("../../../compatibility/pairing-preview.json")).unwrap()
}
fn scan(stored: &str) -> Scan {
    Scan::new(stored.into(), 0, Limits::default()).unwrap()
}
fn view(v: &Preview) -> Value {
    json!({"spaces":v.spaces().iter().map(|s| json!({"id":s.id.as_str(),"name":s.name,"icon":s.icon,"color":s.color,"profile":s.profile.as_str(),"theme":s.theme,"light":s.light,"dark":s.dark})).collect::<Vec<_>>(),
        "names":v.profile_names(), "tombstones":v.tombstones(), "skipped":v.skipped_entities()})
}

#[test]
fn native_preview_and_exact_get_updates_requests() {
    for c in fixture()["cases"].as_array().unwrap() {
        let name = c["case"].as_str().unwrap();
        if !c["result"]["error"].is_null()
            || matches!(
                name,
                "live-then-deleted"
                    | "unreadable-newer"
                    | "empty-owner"
                    | "birthday-mid-preview"
                    | "equal-version"
            )
        {
            continue;
        }
        let mut s = scan("");
        let mut result = None;
        for (i, raw) in c["responses"].as_array().unwrap().iter().enumerate() {
            let request = s.request(0).unwrap();
            assert_eq!(hex(request.body()), c["requests"][i], "{name}");
            result = s
                .accept(
                    request,
                    &unhex(raw.as_str().unwrap()),
                    0,
                    &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
                )
                .unwrap();
            if i + 1 < c["responses"].as_array().unwrap().len() {
                assert!(result.is_none());
            }
        }
        assert_eq!(view(&result.unwrap()), c["result"], "{name}");
        assert_eq!(s.request(0).unwrap_err(), Error::Retired);
    }
}

#[test]
fn stale_or_partial_native_observations_never_authorize_absence_or_choices() {
    for c in fixture()["cases"].as_array().unwrap() {
        let name = c["case"].as_str().unwrap();
        if !matches!(
            name,
            "live-then-deleted"
                | "unreadable-newer"
                | "empty-owner"
                | "equal-version"
                | "birthday-mid-preview"
        ) {
            continue;
        }
        let mut s = scan("");
        let mut result = None;
        for raw in c["responses"].as_array().unwrap() {
            let request = s.request(0).unwrap();
            let response = s.accept(
                request,
                &unhex(raw.as_str().unwrap()),
                0,
                &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
            );
            match response {
                Err(error) if name == "birthday-mid-preview" => {
                    assert_eq!(error, Error::ReconfigurationRequired);
                    assert_eq!(s.request(0).unwrap_err(), Error::Retired);
                    break;
                }
                response => result = response.unwrap(),
            }
        }
        if name == "birthday-mid-preview" {
            assert!(result.is_none());
            continue;
        }
        let result = result.unwrap();
        assert!(result.spaces().is_empty(), "{name}");
        if name == "live-then-deleted" || name == "equal-version" {
            assert!(result.profile_names().is_empty());
        }
        assert!(result.skipped_entities() > 0);
    }
}

#[test]
fn birthday_errors_and_native_server_errors_retire_the_whole_scan() {
    let f = fixture();
    for (name, stored, error) in [
        (
            "birthday-stored-mismatch",
            "old",
            Error::ReconfigurationRequired,
        ),
        ("not-my-birthday", "", Error::ReconfigurationRequired),
        (
            "server-error",
            "",
            Error::Protocol(updates::Error::Server(3)),
        ),
    ] {
        let c = f["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["case"] == name)
            .unwrap();
        let mut s = scan(stored);
        let request = s.request(0).unwrap();
        assert_eq!(
            s.accept(
                request,
                &unhex(c["responses"][0].as_str().unwrap()),
                0,
                &SymmetricKey::from_bytes(&[34; 32]).unwrap()
            )
            .unwrap_err(),
            error
        );
        assert_eq!(s.request(0).unwrap_err(), Error::Retired);
    }
}

#[test]
fn cancellation_cross_scan_callbacks_and_expired_final_response() {
    let f = fixture();
    let bytes = unhex(f["cases"][0]["responses"][0].as_str().unwrap());
    let mut a = scan("");
    let mut b = scan("");
    let old = a.request(0).unwrap();
    let current = b.request(0).unwrap();
    assert_eq!(
        b.accept(
            old,
            &bytes,
            0,
            &SymmetricKey::from_bytes(&[34; 32]).unwrap()
        )
        .unwrap_err(),
        Error::StaleRequest
    );
    assert!(
        b.accept(
            current,
            &bytes,
            0,
            &SymmetricKey::from_bytes(&[34; 32]).unwrap()
        )
        .unwrap()
        .is_some()
    );
    let mut s = scan("");
    let request = s.request(0).unwrap();
    s.cancel();
    assert_eq!(
        s.accept(
            request,
            &bytes,
            0,
            &SymmetricKey::from_bytes(&[34; 32]).unwrap()
        )
        .unwrap_err(),
        Error::Retired
    );
    let mut s = scan("");
    let request = s.request(0).unwrap();
    assert_eq!(s.request(0).unwrap_err(), Error::Busy);
    assert_eq!(
        s.accept(
            request,
            &bytes,
            120_000,
            &SymmetricKey::from_bytes(&[34; 32]).unwrap()
        )
        .unwrap_err(),
        Error::TimedOut
    );
    assert_eq!(s.request(0).unwrap_err(), Error::Retired);
    let mut s = Scan::new("".into(), 10, Limits::default()).unwrap();
    assert_eq!(s.request(9).unwrap_err(), Error::TimedOut);
}

#[test]
fn page_byte_and_entity_limits_return_no_partial_preview() {
    let f = fixture();
    let c = &f["cases"][2];
    for limits in [
        Limits {
            pages: 1,
            ..Limits::default()
        },
        Limits {
            bytes: 1,
            ..Limits::default()
        },
        Limits {
            entities: 1,
            ..Limits::default()
        },
    ] {
        let mut s = Scan::new("".into(), 0, limits).unwrap();
        let request = s.request(0).unwrap();
        let first = s.accept(
            request,
            &unhex(c["responses"][0].as_str().unwrap()),
            0,
            &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
        );
        match first {
            Ok(result) => {
                assert!(result.is_none());
                let request = s.request(0).unwrap();
                assert_eq!(
                    s.accept(
                        request,
                        &unhex(c["responses"][1].as_str().unwrap()),
                        0,
                        &SymmetricKey::from_bytes(&[34; 32]).unwrap()
                    )
                    .unwrap_err(),
                    Error::Truncated
                );
            }
            Err(error) => assert_eq!(error, Error::Truncated),
        }
        assert_eq!(s.request(0).unwrap_err(), Error::Retired);
    }
}

fn varint(mut n: u64) -> Vec<u8> {
    let mut out = vec![];
    while n >= 128 {
        out.push(n as u8 | 128);
        n >>= 7;
    }
    out.push(n as u8);
    out
}
fn integer(field: u64, n: u64) -> Vec<u8> {
    [varint(field << 3), varint(n)].concat()
}
fn blob(field: u64, b: &[u8]) -> Vec<u8> {
    [varint(field << 3 | 2), varint(b.len() as u64), b.to_vec()].concat()
}

#[test]
fn protobuf_presence_unknown_fields_and_repeated_submessages() {
    assert_eq!(
        updates::decode_response(&[], b"old").unwrap_err(),
        updates::Error::Malformed
    );
    let bytes = [blob(2, &[]), blob(6, b"birthday"), blob(222, b"unknown")].concat();
    let p = updates::decode_response(&bytes, b"old").unwrap();
    assert_eq!(p.marker, b"old");
    assert_eq!(p.birthday, "birthday");
    assert!(!p.more);
    let entry = [
        blob(1, b"id"),
        integer(4, 5),
        blob(23, b"hash"),
        blob(21, &blob(2000, &blob(1, b"cipher"))),
        integer(18, 1),
    ]
    .concat();
    let marker = [integer(1, 2000), blob(2, b"new")].concat();
    let bytes = [
        blob(2, &blob(1, &entry)),
        blob(2, &blob(5, &marker)),
        blob(6, b"b"),
    ]
    .concat();
    let p = updates::decode_response(&bytes, b"old").unwrap();
    assert_eq!(p.entries.len(), 1);
    assert_eq!(p.entries[0].ciphertext, b"cipher");
    assert!(p.entries[0].deleted);
    assert_eq!(p.marker, b"new");
}

#[test]
fn protocol_reset_partial_failure_duplicate_markers_and_malformed_inputs() {
    let marker = [integer(1, 2000), blob(2, b"m")].concat();
    let reset = [marker.clone(), blob(6, &integer(2, 0))].concat();
    for (raw, expected) in [
        (
            [blob(2, &blob(5, &reset)), blob(6, b"b")].concat(),
            updates::Error::ReconfigurationRequired,
        ),
        (
            [
                blob(2, &[blob(5, &marker), blob(5, &marker)].concat()),
                blob(6, b"b"),
            ]
            .concat(),
            updates::Error::Malformed,
        ),
        (
            [blob(2, &[]), blob(6, b"b"), blob(13, &integer(1, 12))].concat(),
            updates::Error::Server(12),
        ),
        (
            [blob(2, &[]), blob(6, b"b"), blob(13, &[])].concat(),
            updates::Error::Server(100),
        ),
        (
            [blob(2, &integer(4, u64::MAX)), blob(6, b"b")].concat(),
            updates::Error::Malformed,
        ),
        (
            vec![0],
            updates::Error::Decode(phi_core::wire::DecodeError::InvalidTag),
        ),
    ] {
        assert_eq!(updates::decode_response(&raw, b"").unwrap_err(), expected);
    }
    for n in 0..256u64 {
        let data = [blob(2, &[]), blob(6, b"b"), integer(4, n)].concat();
        let result = updates::decode_response(&data, b"");
        if n == 0 {
            assert!(result.is_ok());
        } else {
            assert!(result.is_err());
        }
    }
}

fn response(entries: &[Vec<u8>]) -> Vec<u8> {
    [
        blob(
            2,
            &entries.iter().flat_map(|e| blob(1, e)).collect::<Vec<_>>(),
        ),
        blob(6, b"b"),
    ]
    .concat()
}
fn space(id: &str, owner: &str, name: phi_core::wire::Scalar) -> Vec<u8> {
    use phi_core::{keys::seal_symmetric, merge::client_tag_hash, wire::*};
    let plain = PhiEntity {
        kind: Some(EntityKind::Space(SpaceEntity {
            space_uuid: id.into(),
            profile_uuid: Some(SettingValue::string(owner, 1)),
            name: Some(SettingValue {
                value: Some(name),
                ..Default::default()
            }),
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode();
    let cipher = seal_symmetric(&plain, &SymmetricKey::from_bytes(&[34; 32]).unwrap()).unwrap();
    [
        blob(1, b"entity"),
        integer(4, 1),
        blob(23, client_tag_hash(&format!("phi-space:{id}")).as_bytes()),
        blob(21, &blob(2000, &blob(1, &cipher))),
    ]
    .concat()
}

#[test]
fn canonical_identity_ambiguity_and_wrong_scalar_cannot_become_default_data() {
    use phi_core::wire::Scalar;
    let mut s = scan("");
    let request = s.request(0).unwrap();
    let bytes = response(&[
        space("e\u{301}", "p", Scalar::String("A".into())),
        space("é", "p", Scalar::String("B".into())),
    ]);
    assert_eq!(
        s.accept(
            request,
            &bytes,
            0,
            &SymmetricKey::from_bytes(&[34; 32]).unwrap()
        )
        .unwrap_err(),
        Error::AmbiguousIdentity
    );
    let mut s = scan("");
    let request = s.request(0).unwrap();
    let bytes = response(&[
        space("s", "p", Scalar::Int(1)),
        space("incognito-space", "p", Scalar::String("Private".into())),
    ]);
    let result = s
        .accept(
            request,
            &bytes,
            0,
            &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
        )
        .unwrap()
        .unwrap();
    assert!(result.spaces().is_empty());
    assert_eq!(result.skipped_entities(), 2);
    let mut s = scan("");
    let request = s.request(0).unwrap();
    let bytes = response(&[
        space("a\u{301}", "p", Scalar::String("A".into())),
        space("b", "p", Scalar::String("B".into())),
    ]);
    let result = s
        .accept(
            request,
            &bytes,
            0,
            &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        result
            .spaces()
            .iter()
            .map(|s| s.id.as_str())
            .collect::<Vec<_>>(),
        vec!["b", "a\u{301}"]
    );
}

#[test]
fn tombstone_before_live_is_incomplete_and_wrong_key_is_not_empty_account() {
    use phi_core::{merge::client_tag_hash, wire::Scalar};
    let dead = [
        integer(4, 2),
        integer(18, 1),
        blob(23, client_tag_hash("phi-space:s").as_bytes()),
    ]
    .concat();
    let live = space("s", "p", Scalar::String("New".into()));
    let mut s = scan("");
    let request = s.request(0).unwrap();
    let result = s
        .accept(
            request,
            &response(&[dead, live.clone()]),
            0,
            &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
        )
        .unwrap()
        .unwrap();
    assert!(result.spaces().is_empty());
    assert_eq!(result.skipped_entities(), 1);
    let mut s = Scan::new("".into(), 0, Limits::default()).unwrap();
    let request = s.request(0).unwrap();
    let result = s
        .accept(
            request,
            &response(&[live]),
            0,
            &SymmetricKey::from_bytes(&[35; 32]).unwrap(),
        )
        .unwrap()
        .unwrap();
    assert!(result.spaces().is_empty());
    assert_eq!(result.skipped_entities(), 1);
}

#[test]
fn malformed_wire_is_bounded_before_entry_allocation_and_never_panics() {
    let bytes = [blob(2, &[0x0a, 0].repeat(200_001)), blob(6, b"b")].concat();
    assert_eq!(
        updates::decode_response(&bytes, b"").unwrap_err(),
        updates::Error::Decode(phi_core::wire::DecodeError::TooLarge)
    );
    let mut seed = 0x295fa3u64;
    for size in 0..512 {
        let data = (0..size)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect::<Vec<_>>();
        let _ = updates::decode_response(&data, b"");
    }
    let mut s = scan("");
    let request = s.request(0).unwrap();
    assert!(
        s.accept(
            request,
            &[0x80],
            0,
            &SymmetricKey::from_bytes(&[34; 32]).unwrap()
        )
        .is_err()
    );
    assert_eq!(s.request(0).unwrap_err(), Error::Retired);
}
