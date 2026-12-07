use phi_core::{keys::SymmetricKey, pairing::registry};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
fn rows(values: &[phi_core::pairing::profiles::Remote]) -> Value {
    json!(
        values
            .iter()
            .map(|r| json!({"id":r.id.as_str(),"name":r.name,"default":r.is_default}))
            .collect::<Vec<_>>()
    )
}
#[test]
fn native_listing_order_readability_defaults_and_live_name_projection() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../../compatibility/profile-listing.json")).unwrap();
    assert_eq!(fixture["cases"].as_array().unwrap().len(), 16);
    for c in fixture["cases"].as_array().unwrap() {
        if !c["result"]["error"].is_null() {
            continue;
        }
        let raw = serde_json::to_vec(
            &c["ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|id| json!({"profile_uuid":id}))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let ids = registry::decode_list(&raw);
        if matches!(c["case"].as_str().unwrap(), "duplicate" | "canonical-alias") {
            assert!(ids.is_err());
            continue;
        }
        let ids = ids.unwrap();
        let mut result = Vec::new();
        for id in &ids {
            let envelope=c["envelopes"][id.as_str()].as_str().map(|e| {
                let body=serde_json::to_vec(&json!({"profile_uuid":if c["wrong_id"]==true {"wrong"}else{id.as_str()},"profile_key_envelope":e})).unwrap();
                registry::decode_envelope(id,&body)
            });
            if c["wrong_id"] == true {
                assert_eq!(
                    envelope.unwrap().unwrap_err(),
                    registry::Error::WrongIdentity
                );
                continue;
            }
            let envelope = envelope.map(Result::unwrap);
            result.push(registry::describe(
                id,
                envelope.as_deref(),
                &SymmetricKey::from_bytes(&[17; 32]).unwrap(),
            ));
        }
        if c["wrong_id"] == true {
            continue;
        }
        if c["case"] == "short" {
            assert!(result[0].name.is_none());
            continue;
        }
        assert_eq!(rows(&result), c["result"]["all"], "{}", c["case"]);
        let names: BTreeMap<String, String> = c["names"]
            .as_object()
            .map(|n| {
                n.iter()
                    .map(|(k, v)| (k.clone(), v.as_str().unwrap().into()))
                    .collect()
            })
            .unwrap_or_default();
        let deleted: BTreeSet<String> = c["deleted"]
            .as_array()
            .map(|n| {
                n.iter()
                    .map(|v| {
                        phi_core::merge::client_tag_hash(&format!(
                            "phi-profile:{}",
                            v.as_str().unwrap()
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let visible = registry::visible(&result, &names, &deleted).unwrap();
        if c["case"] == "unreadable-rename" {
            assert!(visible[0].name.is_none());
        } else {
            assert_eq!(rows(&visible), c["result"]["visible"], "{}", c["case"]);
        }
    }
}
#[test]
fn malformed_or_ambiguous_registry_json_is_not_empty_success() {
    for bytes in [
        b"null".as_slice(),
        b"{}",
        b"[{\"profile_uuid\":\"\"}]",
        b"[{\"profile_uuid\":\"a\",\"profile_uuid\":\"b\"}]",
        b"[{\"profile_uuid\":9}]",
    ] {
        assert!(registry::decode_list(bytes).is_err());
    }
    let id = phi_core::ids::ProfileUuid::new("p".into()).unwrap();
    for e in ["!", "AQ=", "AA A="] {
        assert!(
            registry::decode_envelope(
                &id,
                &serde_json::to_vec(&json!({"profile_uuid":"p","profile_key_envelope":e})).unwrap()
            )
            .is_err()
        );
    }
    assert!(registry::decode_list(&vec![b' '; phi_core::wire::MAX_MESSAGE_BYTES + 1]).is_err());
    assert_eq!(
        registry::profile_path(&phi_core::ids::ProfileUuid::new("A /?%\0设备".into()).unwrap()),
        "/keys/v1/profiles/A%20%2F%3F%25%00%E8%AE%BE%E5%A4%87"
    );
}

#[test]
fn registry_ids_and_space_owners_share_one_unambiguous_namespace() {
    use phi_core::{
        ids::{ProfileUuid, SpaceUuid},
        pairing::{profiles, spaces},
    };
    let rows = vec![profiles::Remote {
        id: ProfileUuid::new("é".into()).unwrap(),
        name: Some("Profile".into()),
        is_default: None,
    }];
    let mut spaces = vec![spaces::Remote {
        id: SpaceUuid::new("s".into()).unwrap(),
        profile: ProfileUuid::new("e\u{301}".into()).unwrap(),
        is_default: false,
        name: String::new(),
        color: String::new(),
        icon: String::new(),
        theme: String::new(),
        light: -1,
        dark: -1,
    }];
    assert_eq!(
        registry::validate_owners(&rows, &spaces),
        Err(registry::Error::AmbiguousIdentity)
    );
    spaces[0].profile = rows[0].id.clone();
    assert!(registry::validate_owners(&rows, &spaces).is_ok());
}
