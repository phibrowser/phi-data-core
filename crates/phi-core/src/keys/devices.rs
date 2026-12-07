//! Account-scoped device observations. A public status alone grants no key use.
use super::DevicePublicKey;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Device {
    pub id: String,
    pub public_key: Vec<u8>,
    pub status: String,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Observation {
    Missing,
    Active,
    Revoked,
    PublicKeyMismatch,
    Invalid,
}

fn existing(status: &str, public_key: &[u8], expected: &[u8]) -> Observation {
    match status {
        "revoked" => Observation::Revoked,
        "active" if public_key == expected => Observation::Active,
        "active" => Observation::PublicKeyMismatch,
        _ => Observation::Invalid,
    }
}
pub fn observe(expected: &DevicePublicKey, devices: &[Device]) -> Observation {
    let id = expected.id();
    let mut matching = devices.iter().filter(|device| device.id == id);
    let Some(device) = matching.next() else {
        return Observation::Missing;
    };
    if matching.next().is_some() {
        return Observation::Invalid;
    }
    existing(&device.status, &device.public_key, expected.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pinned_service_refusals_precede_mutation_and_target_status_is_unambiguous() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../compatibility/device-registration.json"
        ))
        .unwrap();
        for case in fixture["cases"].as_array().unwrap() {
            let public: &[u8] = if case["same_public_key"] == true {
                &[1, 2, 3]
            } else {
                &[1, 2, 4]
            };
            let observed = existing(case["status"].as_str().unwrap(), public, &[1, 2, 3]);
            let expected = match case["outcome"].as_str().unwrap() {
                "revoked" => Observation::Revoked,
                "public_key_mismatch" => Observation::PublicKeyMismatch,
                "ok" | "write_failed" => Observation::Active,
                _ => panic!(),
            };
            assert_eq!(observed, expected);
            assert_eq!(
                case["exec_called"].as_bool().unwrap(),
                observed == Observation::Active
            );
        }
        let key = DevicePublicKey::from_bytes(&[1; 32]).unwrap();
        let device = Device {
            id: key.id(),
            public_key: key.as_bytes().to_vec(),
            status: "active".into(),
        };
        assert_eq!(observe(&key, &[]), Observation::Missing);
        assert_eq!(
            observe(&key, std::slice::from_ref(&device)),
            Observation::Active
        );
        assert_eq!(
            observe(&key, &[device.clone(), device.clone()]),
            Observation::Invalid
        );
        assert_eq!(
            observe(
                &key,
                &[Device {
                    status: "future".into(),
                    ..device
                }]
            ),
            Observation::Invalid
        );
    }
}
