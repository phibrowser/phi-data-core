use phi_core::keys::{
    self, Error, SymmetricKey,
    profiles::{self, Payload},
};
use serde_json::{Value, json};

fn ark() -> SymmetricKey {
    SymmetricKey::from_bytes(&[17; 32]).unwrap()
}
fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
fn fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../../compatibility/profile-envelopes.json"
    ))
    .unwrap()
}
fn sealed(plain: &str) -> Vec<u8> {
    keys::seal_symmetric(plain.as_bytes(), &ark()).unwrap()
}
fn plaintext(envelope: &[u8]) -> Value {
    serde_json::from_slice(keys::open_symmetric(envelope, &ark()).unwrap().expose()).unwrap()
}

#[test]
fn native_profile_payloads_preserve_parsing_but_require_installable_keys() {
    let f = fixture();
    let mut seen = 0;
    let mut short = 0;
    for row in f["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["kind"] == "decode")
    {
        seen += 1;
        let result = Payload::open(&unhex(row["envelope"].as_str().unwrap()), &ark());
        if let Some(opened) = row.get("opened") {
            let key = unhex(opened["key"].as_str().unwrap());
            if key.len() != 32 {
                short += 1;
                assert!(matches!(result, Err(Error::InvalidKeyLength)), "{row}");
            } else {
                let actual = result.unwrap();
                assert_eq!(actual.key().expose().as_slice(), key, "{row}");
                assert_eq!(actual.name(), opened["name"].as_str().unwrap(), "{row}");
                assert_eq!(actual.is_default(), opened["default"].as_bool(), "{row}");
            }
        } else {
            assert!(result.is_err(), "{row}");
        }
    }
    assert_eq!(seen, 65);
    assert_eq!(short, 10);
}

#[test]
fn metadata_candidates_match_native_flags_and_never_demote_default() {
    let f = fixture();
    let mut seen = 0;
    for row in f["cases"].as_array().unwrap().iter().filter(|r| {
        r["kind"] == "backfill"
            && r["conflicts"] == 0
            && r["missing"] == false
            && r["current"] == true
    }) {
        seen += 1;
        let original = unhex(row["envelope"].as_str().unwrap());
        let next = profiles::backfill_default(&original, row["desired"].as_bool().unwrap(), &ark())
            .unwrap();
        let expected_write = row["calls"].as_array().unwrap().iter().any(|v| v == "cas");
        assert_eq!(next.is_some(), expected_write, "{row}");
        let actual = next.as_deref().unwrap_or(&original);
        assert_eq!(plaintext(actual), row["after"], "{row}");
        assert_eq!(
            Payload::open(actual, &ark()).unwrap().key().expose(),
            Payload::open(&original, &ark()).unwrap().key().expose()
        );
    }
    assert_eq!(seen, 14);
}

#[test]
fn metadata_updates_preserve_raw_unknown_values_and_first_duplicate_fields() {
    let raw = r#"{"v":true,"key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9==","name":"original","name":"ignored","default":null,"default":false,"big":12345678901234567890123456789012345678901234567890,"exponent":1.2300e+400,"future":{"x":[1.00, false, "\u0041"]}}"#;
    let envelope = sealed(raw);
    let updated = profiles::backfill_default(&envelope, true, &ark())
        .unwrap()
        .unwrap();
    let p = keys::open_symmetric(&updated, &ark()).unwrap();
    let text = std::str::from_utf8(p.expose()).unwrap();
    for fragment in [
        r#""v":true"#,
        r#""key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9=="#,
        r#""big":12345678901234567890123456789012345678901234567890"#,
        r#""exponent":1.2300e+400"#,
        r#""future":{"x":[1.00, false, "\u0041"]}"#,
    ] {
        assert!(text.contains(fragment), "missing {fragment}");
    }
    assert_eq!(text.matches("\"default\"").count(), 2);
    let opened = Payload::open(&updated, &ark()).unwrap();
    assert_eq!(opened.name(), "original");
    assert_eq!(opened.is_default(), Some(true));
    assert!(
        profiles::backfill_default(&updated, false, &ark())
            .unwrap()
            .is_none()
    );
}

#[test]
fn new_profile_and_domain_payloads_interoperate_and_redact_secrets() {
    let key = SymmetricKey::from_bytes(&[34; 32]).unwrap();
    let mut probes = vec![];
    for flag in [None, Some(false), Some(true)] {
        let name = "Secret-name\0设备\n\"\\";
        let cipher = profiles::seal(&key, name, flag, &ark()).unwrap();
        let second = profiles::seal(&key, name, flag, &ark()).unwrap();
        assert_ne!(cipher, second);
        let opened = Payload::open(&cipher, &ark()).unwrap();
        assert_eq!(opened.key().expose(), key.expose());
        assert_eq!(opened.name(), name);
        assert_eq!(opened.is_default(), flag);
        assert_eq!(format!("{opened:?}"), "ProfilePayload([REDACTED])");
        let obj = plaintext(&cipher);
        assert_eq!(obj.get("default").is_some(), flag.is_some());
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        probes.push(json!({"kind":"decode","plain":"","envelope":hex(&cipher),"expected":{"key":hex(key.expose()),"name":name,"default":flag}}));
    }
    // Explicit optional synthetic artifact for the independent native opener.
    if let Ok(path) = std::env::var("PHI_PROFILE_ENVELOPE_INTEROP") {
        std::fs::write(path, serde_json::to_vec(&probes).unwrap()).unwrap();
    }
}

#[test]
fn malformed_ciphertext_and_wrong_ark_cannot_create_metadata_candidates() {
    let envelope = profiles::seal(
        &SymmetricKey::from_bytes(&[5; 32]).unwrap(),
        "name",
        None,
        &ark(),
    )
    .unwrap();
    for i in 0..envelope.len() {
        let mut bad = envelope.clone();
        bad[i] ^= 1;
        assert!(Payload::open(&bad, &ark()).is_err());
        assert!(profiles::backfill_default(&bad, true, &ark()).is_err());
    }
    for i in 0..envelope.len() {
        assert!(Payload::open(&envelope[..i], &ark()).is_err());
    }
    assert!(
        profiles::backfill_default(
            &envelope,
            true,
            &SymmetricKey::from_bytes(&[18; 32]).unwrap()
        )
        .is_err()
    );
}

#[test]
fn escaped_output_and_encrypted_input_share_the_message_budget() {
    let key = SymmetricKey::from_bytes(&[5; 32]).unwrap();
    let big = "\0".repeat(phi_core::wire::MAX_MESSAGE_BYTES / 6 + 1);
    assert!(matches!(
        profiles::seal(&key, &big, Some(false), &ark()),
        Err(Error::InputTooLarge)
    ));
    assert!(matches!(
        profiles::seal(
            &key,
            &"x".repeat(phi_core::wire::MAX_MESSAGE_BYTES + 1),
            None,
            &ark()
        ),
        Err(Error::InputTooLarge)
    ));
    let mut oversized = vec![0; phi_core::wire::MAX_MESSAGE_BYTES + 30];
    oversized[0] = 1;
    assert!(matches!(
        Payload::open(&oversized, &ark()),
        Err(Error::InputTooLarge)
    ));
}

#[test]
fn escaped_base64_uses_the_same_key_and_malformed_authenticated_text_is_refused() {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode([255; 32]);
    assert!(encoded.contains('/'));
    for value in [
        encoded.clone(),
        encoded.replace('/', "\\/"),
        encoded.replace('/', "\\u002f"),
        encoded.replace('/', "\\u002F"),
    ] {
        let plain = format!(r#"{{"v":1,"key":"{value}","name":"test"}}"#);
        let payload = Payload::open(&sealed(&plain), &ark()).unwrap();
        assert_eq!(payload.key().expose(), &[255; 32]);
    }
    for value in [
        format!("{}!", &encoded[..40]),
        "\\ud83d\\ude00".into(),
        "\\n".into(),
        "\\u00e9".into(),
    ] {
        let plain = format!(r#"{{"v":1,"key":"{value}"}}"#);
        assert!(Payload::open(&sealed(&plain), &ark()).is_err());
    }
}
