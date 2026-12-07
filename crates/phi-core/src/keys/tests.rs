use super::*;
use serde_json::Value;

fn fixture() -> Value {
    serde_json::from_str(include_str!("../../tests/fixtures/key_crypto.json")).unwrap()
}
fn unhex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn error(text: &str) -> Error {
    match text {
        "bad_format" => Error::BadFormat,
        "bad_version" => Error::BadVersion,
        "decrypt_failed" => Error::DecryptFailed,
        _ => panic!("unknown oracle error"),
    }
}

#[test]
fn pinned_native_recovery_codes_derivations_and_device_identities_match() {
    let fixture = fixture();
    let mut counts = [0; 4];
    for row in fixture["cases"].as_array().unwrap() {
        match row["kind"].as_str().unwrap() {
            "code" => {
                let entropy =
                    RecoveryEntropy::from_bytes(&unhex(row["entropy"].as_str().unwrap())).unwrap();
                assert_eq!(
                    recovery::encode(&entropy).expose(),
                    row["code"].as_str().unwrap()
                );
                assert_eq!(row["code"], row["windows"]);
                counts[0] += 1;
            }
            "decode" => {
                let result = recovery::decode(row["input"].as_str().unwrap());
                if row["entropy"].is_null() {
                    assert!(matches!(result, Err(Error::InvalidRecoveryCode)), "{row}");
                } else {
                    assert_eq!(
                        hex(result.unwrap().expose()),
                        row["entropy"].as_str().unwrap(),
                        "{row}"
                    );
                }
                counts[1] += 1;
            }
            "derive" => {
                let entropy =
                    RecoveryEntropy::from_bytes(&unhex(row["entropy"].as_str().unwrap())).unwrap();
                let key =
                    recovery::derive_key(&entropy, &unhex(row["salt"].as_str().unwrap())).unwrap();
                assert_eq!(hex(key.expose()), row["key"].as_str().unwrap());
                counts[2] += 1;
            }
            "identity" => {
                let private =
                    DevicePrivateKey::from_bytes(&unhex(row["private"].as_str().unwrap())).unwrap();
                let public = private.public_key().unwrap();
                assert_eq!(hex(public.as_bytes()), row["public"].as_str().unwrap());
                assert_eq!(public.id(), row["id"].as_str().unwrap());
                assert_eq!(
                    public.verification_code(),
                    row["verification"].as_str().unwrap()
                );
                assert_eq!(row["verification"], row["windows"]);
                counts[3] += 1;
            }
            _ => {}
        }
    }
    assert_eq!(counts, [128, 1676, 128, 32]);
}

#[test]
fn native_randomized_envelopes_and_every_recorded_corruption_match() {
    let fixture = fixture();
    let mut successes = 0;
    let mut refusals = 0;
    for row in fixture["cases"].as_array().unwrap() {
        let kind = row["kind"].as_str().unwrap();
        if !["aes", "hpke"].contains(&kind) {
            continue;
        }
        let key = unhex(row["key"].as_str().unwrap());
        let envelope = unhex(row["envelope"].as_str().unwrap());
        let result = if kind == "aes" {
            open_symmetric(&envelope, &SymmetricKey::from_bytes(&key).unwrap())
        } else {
            open_device(&envelope, &DevicePrivateKey::from_bytes(&key).unwrap())
        };
        if let Some(expected) = row["error"].as_str() {
            assert!(
                matches!(result,Err(actual) if actual==error(expected)),
                "{row}"
            );
            refusals += 1;
        } else {
            assert_eq!(
                hex(result.unwrap().expose()),
                row["opened"].as_str().unwrap()
            );
            successes += 1;
        }
    }
    assert_eq!((successes, refusals), (16, 288));
}

#[test]
fn unicode_recovery_mapping_is_frozen_to_the_complete_native_scalar_scan() {
    let reference: Value =
        serde_json::from_str(include_str!("../../tests/fixtures/recovery_unicode.json")).unwrap();
    let witnesses = reference["cases"][0]["mappings"].as_array().unwrap();
    let expected: Vec<_> = witnesses
        .iter()
        .map(|r| serde_json::json!({"scalar":r["scalar"],"ascii":r["ascii"]}))
        .collect();
    let actual:Vec<_>=(128..=0x10ffff).filter_map(char::from_u32).filter_map(|c| {
        recovery::unicode_symbols(c).map(|ascii|serde_json::json!({"scalar":c as u32,"ascii":std::str::from_utf8(ascii).unwrap()}))
    }).collect();
    assert_eq!(actual, expected);
    for row in witnesses {
        assert_eq!(
            hex(recovery::decode(row["input"].as_str().unwrap())
                .unwrap()
                .expose()),
            row["entropy"].as_str().unwrap()
        );
        assert_eq!(
            hex(recovery::decode(row["canonical"].as_str().unwrap())
                .unwrap()
                .expose()),
            row["entropy"].as_str().unwrap()
        );
    }
    let original = witnesses[0]["canonical"].as_str().unwrap();
    for insert in ["U\u{301}", "-\u{301}", "\u{200d}", "\t", "\n"] {
        assert!(recovery::decode(&(insert.to_owned() + original)).is_err());
    }
}

#[test]
fn encryption_has_fresh_randomness_and_key_installation_requires_32_plaintext_bytes() {
    let private = DevicePrivateKey::generate().unwrap();
    let public = private.public_key().unwrap();
    let key = SymmetricKey::generate().unwrap();
    for size in [0, 1, 16, 31, 32, 33, 257] {
        let plain = vec![0x73; size];
        let device = seal_device(&plain, &public).unwrap();
        let symmetric = seal_symmetric(&plain, &key).unwrap();
        assert_eq!(device.len(), size + 49);
        assert_eq!(symmetric.len(), size + 29);
        assert_eq!(open_device(&device, &private).unwrap().expose(), plain);
        assert_eq!(open_symmetric(&symmetric, &key).unwrap().expose(), plain);
        assert_ne!(
            &device[1..33],
            &seal_device(&plain, &public).unwrap()[1..33]
        );
        assert_ne!(
            &symmetric[1..13],
            &seal_symmetric(&plain, &key).unwrap()[1..13]
        );
        if size == 32 {
            assert_eq!(
                open_device_key(&device, &private).unwrap().expose(),
                plain.as_slice()
            );
            assert_eq!(
                open_symmetric_key(&symmetric, &key).unwrap().expose(),
                plain.as_slice()
            );
        } else {
            assert!(matches!(
                open_device_key(&device, &private),
                Err(Error::InvalidKeyLength)
            ));
            assert!(matches!(
                open_symmetric_key(&symmetric, &key),
                Err(Error::InvalidKeyLength)
            ));
        }
    }
}

#[test]
fn wrong_keys_low_order_points_and_random_failures_never_return_plaintext_or_ciphertext() {
    let private = DevicePrivateKey::from_bytes(&[3; 32]).unwrap();
    let public = private.public_key().unwrap();
    let other = DevicePrivateKey::from_bytes(&[4; 32]).unwrap();
    let key = SymmetricKey::from_bytes(&[5; 32]).unwrap();
    let other_key = SymmetricKey::from_bytes(&[6; 32]).unwrap();
    let device = seal_device(b"synthetic secret", &public).unwrap();
    let symmetric = seal_symmetric(b"synthetic secret", &key).unwrap();
    assert!(matches!(
        open_device(&device, &other),
        Err(Error::DecryptFailed)
    ));
    assert!(matches!(
        open_symmetric(&symmetric, &other_key),
        Err(Error::DecryptFailed)
    ));
    for point in [[0; 32], {
        let mut p = [0; 32];
        p[0] = 1;
        p
    }] {
        assert!(matches!(
            seal_device(
                b"synthetic secret",
                &DevicePublicKey::from_bytes(&point).unwrap()
            ),
            Err(Error::EncryptFailed)
        ));
        let mut bad = device.clone();
        bad[1..33].copy_from_slice(&point);
        assert!(matches!(
            open_device(&bad, &private),
            Err(Error::DecryptFailed)
        ));
    }
    assert!(matches!(
        random_with::<32>(|bytes| {
            bytes[..8].fill(0x55);
            Err(Error::RandomUnavailable)
        }),
        Err(Error::RandomUnavailable)
    ));
    envelope::entropy_failure(b"synthetic secret", &private, &key);
    let mut oversized = vec![0; crate::wire::MAX_MESSAGE_BYTES + 50];
    oversized[0] = 1;
    assert!(matches!(
        seal_device(&oversized, &public),
        Err(Error::InputTooLarge)
    ));
    assert!(matches!(
        seal_symmetric(&oversized, &key),
        Err(Error::InputTooLarge)
    ));
    assert!(matches!(
        open_device(&oversized, &private),
        Err(Error::InputTooLarge)
    ));
    assert!(matches!(
        open_symmetric(&oversized, &key),
        Err(Error::InputTooLarge)
    ));
}

#[test]
fn secret_boundaries_refuse_wrong_lengths_and_redact_debug_output() {
    for size in [0, 1, 16, 31, 33, 64] {
        assert!(SymmetricKey::from_bytes(&vec![1; size]).is_err());
        assert!(DevicePrivateKey::from_bytes(&vec![1; size]).is_err());
        assert!(DevicePublicKey::from_bytes(&vec![1; size]).is_err());
    }
    for size in [0, 1, 15, 17, 32] {
        assert!(RecoveryEntropy::from_bytes(&vec![1; size]).is_err());
    }
    let key = SymmetricKey::from_bytes(&(0..32).collect::<Vec<_>>()).unwrap();
    assert_eq!(
        key.chromium_passphrase().expose(),
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    );
    assert_eq!(format!("{key:?}"), "SymmetricKey([REDACTED])");
    assert_eq!(
        format!("{:?}", key.chromium_passphrase()),
        "SecretText([REDACTED])"
    );
    // Text that a host supplied is taken as it is, and never printed.
    let typed = SecretText::from_utf8("ａbc-ＤＥ f".as_bytes()).unwrap();
    assert_eq!(typed.expose(), "ａbc-ＤＥ f");
    assert_eq!(format!("{typed:?}"), "SecretText([REDACTED])");
    assert_eq!(SecretText::from_utf8(b"").unwrap().expose(), "");
    assert_eq!(
        SecretText::from_utf8(&[0xff, 0xfe]).err(),
        Some(Error::BadFormat)
    );
    // A copy of a secret is overwritten in place.
    let mut copy = *b"secret bytes";
    wipe(&mut copy);
    assert_eq!(copy, [0; 12]);
    wipe(&mut []);
    let entropy = RecoveryEntropy::generate().unwrap();
    assert_eq!(
        recovery::decode(recovery::encode(&entropy).expose())
            .unwrap()
            .expose(),
        entropy.expose()
    );
    let envelope = seal_symmetric(b"synthetic only", &key).unwrap();
    assert_eq!(
        format!("{:?}", open_symmetric(&envelope, &key).unwrap()),
        "SecretBytes([REDACTED])"
    );
}

// Optional host verification output, composed exclusively from fixed synthetic
// fixture keys. No production feature or API exposes deterministic randomness.
#[test]
fn write_synthetic_native_interoperability_probe() {
    let Ok(path) = std::env::var("PHI_CRYPTO_INTEROP_OUTPUT") else {
        return;
    };
    let mut output = vec![];
    for row in fixture()["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r.get("plain").is_some())
    {
        let raw = unhex(row["key"].as_str().unwrap());
        let plain = unhex(row["plain"].as_str().unwrap());
        let envelope = if row["kind"] == "aes" {
            seal_symmetric(&plain, &SymmetricKey::from_bytes(&raw).unwrap()).unwrap()
        } else {
            seal_device(
                &plain,
                &DevicePrivateKey::from_bytes(&raw)
                    .unwrap()
                    .public_key()
                    .unwrap(),
            )
            .unwrap()
        };
        output.push(serde_json::json!({"kind":row["kind"],"key":row["key"],"plain":row["plain"],"envelope":hex(&envelope)}));
    }
    std::fs::write(path, serde_json::to_vec(&output).unwrap()).unwrap();
}
