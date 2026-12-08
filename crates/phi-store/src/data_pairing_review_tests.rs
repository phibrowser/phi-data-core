use super::pairing_preview_tests::{envelope, page, setup};
use super::*;
use crate::data::{
    pairing_preview::HttpResponse,
    pairing_review::{Choices, InventoryResult, NativeProfile},
};
use phi_core::{
    keys::{DevicePrivateKey, SymmetricKey},
    pairing::profiles,
};

pub(super) fn inventory() -> InventoryResult {
    InventoryResult::Observed(vec![NativeProfile {
        id: LocalProfileId::new("Default".into()).unwrap(),
        name: "Local".into(),
        device_only: false,
    }])
}
pub(super) fn complete_preview(
    store: &mut Store<'_, '_>,
    proof: &registration::DeviceAuthorization,
    private: &DevicePrivateKey,
    ark: &SymmetricKey,
    now: u64,
) -> pairing_preview::Handle {
    preview_named(store, proof, private, ark, now, "Old name")
}
fn preview_named(
    store: &mut Store<'_, '_>,
    proof: &registration::DeviceAuthorization,
    private: &DevicePrivateKey,
    ark: &SymmetricKey,
    now: u64,
    name: &str,
) -> pairing_preview::Handle {
    let h = store
        .start_pairing_preview(store.token(), OperationId::from_bytes([21; 16]), proof, now)
        .unwrap();
    let a = store
        .issue_pairing_profile_list(store.token(), &h, now)
        .unwrap();
    store
        .finish_pairing_profile_list(
            a,
            HttpResponse {
                status: 200,
                body: br#"[{"profile_uuid":"p1"}]"#,
            },
            now,
        )
        .unwrap();
    let a = store
        .issue_pairing_profile_key(store.token(), &h, 0, now)
        .unwrap();
    store
        .finish_pairing_profile_key(
            a,
            HttpResponse {
                status: 200,
                body: &envelope("p1", name, ark),
            },
            private,
            now,
        )
        .unwrap();
    let a = store.issue_pairing_page(store.token(), &h, now).unwrap();
    assert!(
        store
            .finish_pairing_page(
                a,
                HttpResponse {
                    status: 200,
                    body: &page()
                },
                private,
                now
            )
            .unwrap()
    );
    h
}
fn choose(
    store: &mut Store<'_, '_>,
    h: &pairing_review::Handle,
    now: u64,
) -> pairing_review::ChoiceHandle {
    store
        .choose_pairing(store.token(), h, Choices::default(), now)
        .unwrap()
}

#[test]
fn confirmation_requires_a_new_completed_scan_and_exact_native_inventory_without_writes() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, proof, ark) = setup(&mut store);
    let before = f.scan();
    let scan = complete_preview(&mut store, &proof, &private, &ark, 0);
    let a = store.issue_pairing_review(store.token(), &scan, 1).unwrap();
    let h = store.finish_pairing_review(a, inventory(), 2).unwrap();
    let view = store.pairing_review(store.token(), &h).unwrap();
    assert_eq!(view.profiles().locals[0].name, "Local");
    assert_eq!(view.profiles().remotes[0].name.as_deref(), Some("Profile"));
    let choices = choose(&mut store, &h, 3);
    assert!(matches!(
        store
            .pairing_choices(store.token(), &choices)
            .unwrap()
            .profiles()[0],
        profiles::Decision::Adopt { .. }
    ));
    assert!(
        store
            .issue_pairing_confirmation(store.token(), &choices, &scan, 4)
            .is_err()
    );
    let fresh = complete_preview(&mut store, &proof, &private, &ark, 5);
    let a = store
        .issue_pairing_confirmation(store.token(), &choices, &fresh, 6)
        .unwrap();
    let confirmed = store
        .finish_pairing_confirmation(a, inventory(), 7)
        .unwrap();
    store
        .validate_pairing_confirmation(store.token(), &confirmed, 8)
        .unwrap();
    assert_eq!(f.scan(), before);
    store.cancel_pairing_review(store.token(), &h).unwrap();
    assert!(
        store
            .validate_pairing_confirmation(store.token(), &confirmed, 9)
            .is_err()
    );
}

#[test]
fn fresh_remote_evidence_cannot_reconfirm_changed_local_mapping_or_profile_data() {
    for change in [
        "UPDATE profiles SET guid='other'",
        "UPDATE profiles SET display_name='Renamed'",
        "INSERT INTO profile_mappings VALUES('Default',CAST('other' AS BLOB),0,0)",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let scan = complete_preview(&mut store, &proof, &private, &ark, 0);
        let a = store.issue_pairing_review(store.token(), &scan, 1).unwrap();
        let h = store.finish_pairing_review(a, inventory(), 2).unwrap();
        let choices = choose(&mut store, &h, 3);
        f.connection().execute_batch(change).unwrap();
        let before = f.scan();
        let fresh = complete_preview(&mut store, &proof, &private, &ark, 5);
        assert!(
            store
                .issue_pairing_confirmation(store.token(), &choices, &fresh, 6)
                .is_err(),
            "{change}"
        );
        assert_eq!(f.scan(), before);
    }
}

// Independent raw framing for synthetic HTTP schedules, not a fixture generator.
fn varint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 128 {
        out.push((n as u8) | 128);
        n >>= 7;
    }
    out.push(n as u8);
}
fn field(out: &mut Vec<u8>, number: u64, bytes: &[u8]) {
    varint(out, number * 8 + 2);
    varint(out, bytes.len() as u64);
    out.extend(bytes);
}
fn int(out: &mut Vec<u8>, number: u64, n: u64) {
    varint(out, number * 8);
    varint(out, n);
}
fn synthetic_page(spaces: &serde_json::Value) -> Vec<u8> {
    let mut updates = Vec::new();
    for row in spaces.as_array().unwrap() {
        let id = row["id"].as_str().unwrap();
        let payload = wire::PhiEntity {
            kind: Some(wire::EntityKind::Space(wire::SpaceEntity {
                space_uuid: id.into(),
                profile_uuid: Some(wire::SettingValue::string(
                    row["profile"].as_str().unwrap(),
                    0,
                )),
                name: Some(wire::SettingValue::string("", 0)),
                icon_name: Some(wire::SettingValue::string("", 0)),
                color_hex: Some(wire::SettingValue::string("", 0)),
                theme_id: Some(wire::SettingValue::string("", 0)),
                overlay_opacity_light: Some(wire::SettingValue {
                    value: Some(wire::Scalar::Int(-1)),
                    ..Default::default()
                }),
                overlay_opacity_dark: Some(wire::SettingValue {
                    value: Some(wire::Scalar::Int(-1)),
                    ..Default::default()
                }),
                ..Default::default()
            })),
            ..Default::default()
        };
        let cipher = phi_core::keys::seal_symmetric(
            &payload.encode(),
            &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
        )
        .unwrap();
        let mut phi = Vec::new();
        field(&mut phi, 1, &cipher);
        let mut specifics = Vec::new();
        field(&mut specifics, 2000, &phi);
        let mut entity = Vec::new();
        field(&mut entity, 1, id.as_bytes());
        int(&mut entity, 4, 1);
        field(&mut entity, 21, &specifics);
        field(
            &mut entity,
            23,
            phi_core::merge::client_tag_hash(&format!("phi-space:{id}")).as_bytes(),
        );
        field(&mut updates, 1, &entity);
    }
    let mut out = Vec::new();
    field(&mut out, 2, &updates);
    field(&mut out, 6, b"birthday");
    out
}
fn native_case_preview(
    store: &mut Store<'_, '_>,
    proof: &registration::DeviceAuthorization,
    private: &DevicePrivateKey,
    ark: &SymmetricKey,
    c: &serde_json::Value,
) -> pairing_preview::Handle {
    use base64::Engine;
    use serde_json::json;
    let h = store
        .start_pairing_preview(store.token(), OperationId::from_bytes([21; 16]), proof, 0)
        .unwrap();
    let remotes = c["remotes"].as_array().unwrap();
    let body = serde_json::to_vec(
        &remotes
            .iter()
            .map(|r| json!({"profile_uuid":r["id"]}))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let a = store
        .issue_pairing_profile_list(store.token(), &h, 0)
        .unwrap();
    store
        .finish_pairing_profile_list(
            a,
            HttpResponse {
                status: 200,
                body: &body,
            },
            0,
        )
        .unwrap();
    for (i, r) in remotes.iter().enumerate() {
        let a = store
            .issue_pairing_profile_key(store.token(), &h, i, 0)
            .unwrap();
        let body=r["name"].as_str().map(|name|{
            let cipher=phi_core::keys::profiles::seal(&SymmetricKey::from_bytes(&[44;32]).unwrap(),name,r["default"].as_bool(),ark).unwrap();
            serde_json::to_vec(&json!({"profile_uuid":r["id"],"profile_key_envelope":base64::engine::general_purpose::STANDARD.encode(cipher)})).unwrap()
        });
        store
            .finish_pairing_profile_key(
                a,
                HttpResponse {
                    status: if body.is_some() { 200 } else { 404 },
                    body: body.as_deref().unwrap_or(&[]),
                },
                private,
                0,
            )
            .unwrap();
    }
    let a = store.issue_pairing_page(store.token(), &h, 0).unwrap();
    assert!(
        store
            .finish_pairing_page(
                a,
                HttpResponse {
                    status: 200,
                    body: &synthetic_page(&c["spaces"])
                },
                private,
                0
            )
            .unwrap()
    );
    h
}

#[test]
fn stored_rows_and_native_enumeration_match_frozen_native_pairing_inputs() {
    use crate::values::RawNumberValue;
    use phi_core::numeric::RawNumber;
    use serde_json::{Value, json};
    let fixture: Value =
        serde_json::from_str(include_str!("../../../compatibility/pairing-input.json")).unwrap();
    assert_eq!(fixture["cases"].as_array().unwrap().len(), 10);
    for c in fixture["cases"].as_array().unwrap() {
        let f = Fixture::new();
        let db = f.connection();
        db.execute_batch("INSERT INTO profiles VALUES('Other','other-guid',NULL,NULL,NULL,0,0,0);UPDATE store_meta SET storage_commit_sequence=2").unwrap();
        for (i, r) in c["locals"].as_array().unwrap().iter().enumerate() {
            let id = r["id"].as_str().unwrap();
            let date = TimestampValue(
                LocalTimestamp::from_apple_reference_bits(r["created"].as_f64().unwrap().to_bits())
                    .unwrap(),
            );
            db.execute(
                "INSERT INTO spaces VALUES(?,?,?,?,?,?,?,?,?,0,0)",
                params![
                    id,
                    r["profile"].as_str().unwrap(),
                    r["name"].as_str().unwrap(),
                    r["color"].as_str().unwrap(),
                    r["icon"].as_str().unwrap(),
                    r["rank"].as_i64().unwrap(),
                    i as i64,
                    date,
                    date
                ],
            )
            .unwrap();
            if let Some(theme) = r["theme"].as_str() {
                db.execute(
                    "INSERT INTO space_preferences VALUES(?,'theme',?,NULL)",
                    params![id, theme],
                )
                .unwrap();
            }
            for key in ["light", "dark"] {
                if let Some(n) = r[key].as_f64() {
                    db.execute(
                        "INSERT INTO space_preferences VALUES(?,?,NULL,?)",
                        params![
                            id,
                            format!("opacity.{key}"),
                            RawNumberValue(RawNumber::Binary64(n.to_bits()))
                        ],
                    )
                    .unwrap();
                }
            }
        }
        for (id, global) in c["mappings"].as_object().unwrap() {
            db.execute(
                "INSERT INTO profile_mappings VALUES(?,?,0,0)",
                params![id, global.as_str().unwrap().as_bytes()],
            )
            .unwrap();
        }
        drop(db);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let before = f.scan();
        let scan = native_case_preview(&mut store, &proof, &private, &ark, c);
        let a = store.issue_pairing_review(store.token(), &scan, 1).unwrap();
        let native = c["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| NativeProfile {
                id: LocalProfileId::new(p["id"].as_str().unwrap().into()).unwrap(),
                name: p["name"].as_str().unwrap().into(),
                device_only: false,
            })
            .collect();
        let h = store
            .finish_pairing_review(a, InventoryResult::Observed(native), 2)
            .unwrap();
        let view = store.pairing_review(store.token(), &h).unwrap();
        let number = |n: Option<RawNumber>| -> Option<f64> {
            n.map(|n| match n {
                RawNumber::Binary64(b) => f64::from_bits(b),
                _ => panic!("native binary64 fixture"),
            })
        };
        let locals=view.spaces().locals.iter().map(|s|{
            let id=match &s.id {SpaceRef::Default=>"default-space",SpaceRef::Space(id)=>id.as_str()};
            let phi_core::timestamp::Parts::AppleReferenceSecondsBits(created)=s.created.parts() else{panic!()};
            json!({"id":id,"profile":s.profile.as_str(),"name":s.name,"color":s.color,"icon":s.icon,"rank":s.sort_order,"created":f64::from_bits(created),"theme":s.theme,"light":number(s.light),"dark":number(s.dark)})
        }).collect::<Vec<_>>();
        let names = |m: &std::collections::BTreeMap<_, String>| {
            m.iter()
                .map(|(k, v): (&phi_core::ids::ProfileUuid, &String)| {
                    (k.as_str().to_owned(), v.clone())
                })
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        let local_names: std::collections::BTreeMap<_, _> = view
            .spaces()
            .local_profile_names
            .iter()
            .map(|(k, v)| (k.as_str(), v))
            .collect();
        assert_eq!(
            json!({"locals":locals,"local_names":local_names,"remote_names":names(&view.spaces().remote_profile_names)}),
            c["result"],
            "{}",
            c["case"]
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn failed_partial_or_changed_native_enumeration_never_becomes_empty_success() {
    for outcome in 0..5 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let scan = complete_preview(&mut store, &proof, &private, &ark, 0);
        let before = f.scan();
        let a = store.issue_pairing_review(store.token(), &scan, 1).unwrap();
        let pending = a.handle().clone();
        let p = NativeProfile {
            id: LocalProfileId::new("Default".into()).unwrap(),
            name: "Local".into(),
            device_only: false,
        };
        let result = match outcome {
            0 => InventoryResult::Unavailable,
            1 => InventoryResult::Observed(vec![]),
            2 => InventoryResult::Observed(vec![p.clone(), p]),
            3 => InventoryResult::Observed(vec![NativeProfile {
                id: LocalProfileId::new("unknown".into()).unwrap(),
                name: "Name".into(),
                device_only: false,
            }]),
            _ => {
                f.connection()
                    .execute("UPDATE profiles SET display_name='Expected'", [])
                    .unwrap();
                InventoryResult::Observed(vec![p])
            }
        };
        assert!(store.finish_pairing_review(a, result, 2).is_err());
        assert!(store.pairing_review(store.token(), &pending).is_err());
        if outcome < 4 {
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn new_review_choices_and_failed_confirmation_refresh_retire_old_permissions() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, proof, ark) = setup(&mut store);
    let scan = complete_preview(&mut store, &proof, &private, &ark, 0);
    let old = store.issue_pairing_review(store.token(), &scan, 1).unwrap();
    let new = store.issue_pairing_review(store.token(), &scan, 1).unwrap();
    assert!(store.finish_pairing_review(old, inventory(), 2).is_err());
    let h = store.finish_pairing_review(new, inventory(), 2).unwrap();
    let stale = choose(&mut store, &h, 3);
    let choices = choose(&mut store, &h, 3);
    assert!(store.pairing_choices(store.token(), &stale).is_err());
    let fresh = complete_preview(&mut store, &proof, &private, &ark, 4);
    let old = store
        .issue_pairing_confirmation(store.token(), &choices, &fresh, 5)
        .unwrap();
    let new = store
        .issue_pairing_confirmation(store.token(), &choices, &fresh, 5)
        .unwrap();
    assert!(
        store
            .finish_pairing_confirmation(old, InventoryResult::Unavailable, 6)
            .is_err()
    );
    let c = store
        .finish_pairing_confirmation(new, inventory(), 6)
        .unwrap();
    store
        .validate_pairing_confirmation(store.token(), &c, 7)
        .unwrap();
    // Failed explicit re-selection also retires the accepted consent. The old
    // preview has been replaced, so new review evidence is required to choose.
    assert!(
        store
            .choose_pairing(store.token(), &h, Choices::default(), 8)
            .is_err()
    );
    assert!(
        store
            .validate_pairing_confirmation(store.token(), &c, 8)
            .is_err()
    );
    let a = store
        .issue_pairing_review(store.token(), &fresh, 9)
        .unwrap();
    let h = store.finish_pairing_review(a, inventory(), 10).unwrap();
    let choices = choose(&mut store, &h, 11);
    let newer = complete_preview(&mut store, &proof, &private, &ark, 12);
    let a = store
        .issue_pairing_confirmation(store.token(), &choices, &newer, 13)
        .unwrap();
    let c = store
        .finish_pairing_confirmation(a, inventory(), 14)
        .unwrap();
    assert!(
        store
            .issue_pairing_confirmation(store.token(), &choices, &fresh, 15)
            .is_err()
    );
    assert!(
        store
            .validate_pairing_confirmation(store.token(), &c, 15)
            .is_err()
    );
}

#[test]
fn native_confirmation_requires_the_same_complete_ordered_inventory_and_a_live_preview() {
    for kind in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let scan = complete_preview(&mut store, &proof, &private, &ark, 0);
        let a = store.issue_pairing_review(store.token(), &scan, 1).unwrap();
        let h = store.finish_pairing_review(a, inventory(), 2).unwrap();
        let choices = choose(&mut store, &h, 3);
        let fresh = complete_preview(&mut store, &proof, &private, &ark, 4);
        let a = store
            .issue_pairing_confirmation(store.token(), &choices, &fresh, 5)
            .unwrap();
        let before = f.scan();
        let result = match kind {
            0 => InventoryResult::Unavailable,
            1 => InventoryResult::Observed(vec![]),
            2 => InventoryResult::Observed(vec![NativeProfile {
                id: LocalProfileId::new("Default".into()).unwrap(),
                name: "Renamed".into(),
                device_only: false,
            }]),
            _ => {
                store.cancel_pairing_preview(store.token(), &fresh).unwrap();
                inventory()
            }
        };
        assert!(store.finish_pairing_confirmation(a, result, 6).is_err());
        assert_eq!(f.scan(), before);
    }
}

fn add_space(f: &Fixture) {
    let db = f.connection();
    let date = TimestampValue(LocalTimestamp::from_unix_milliseconds(10));
    db.execute(
        "INSERT INTO spaces VALUES('local','Default','Work','#fff','work',9,0,?,?,0,0)",
        params![date, date],
    )
    .unwrap();
    db.execute_batch("INSERT INTO space_preferences VALUES('local','theme','night',NULL),('local','unknown','keep',NULL);INSERT INTO profile_mappings VALUES('Default',CAST('p1' AS BLOB),0,0);INSERT INTO space_mappings VALUES(1,'local',CAST('s1' AS BLOB),0,0);UPDATE store_meta SET storage_commit_sequence=2").unwrap();
    db.execute(
        "INSERT INTO space_preferences VALUES('local','opacity.light',NULL,?)",
        [crate::values::RawNumberValue(
            phi_core::numeric::RawNumber::Binary64(0.0f64.to_bits()),
        )],
    )
    .unwrap();
}
fn space_choices() -> Choices {
    let mut choices = Choices::default();
    choices.spaces.insert(
        SpaceRef::Space(phi_core::ids::LocalSpaceId::new("local".into()).unwrap()),
        phi_core::pairing::spaces::Assignment::Existing(
            phi_core::ids::SpaceUuid::new("s1".into()).unwrap(),
        ),
    );
    choices
}
#[test]
fn all_local_review_fields_bind_consent_including_filtered_rows_raw_values_and_mapping_provenance()
{
    for change in [
        "UPDATE profiles SET revision=revision+1",
        "UPDATE profiles SET availability=1",
        "UPDATE spaces SET name='Renamed'",
        "UPDATE spaces SET color_hex='#000'",
        "UPDATE spaces SET icon_name='changed'",
        "UPDATE spaces SET sort_order=2",
        "UPDATE spaces SET display_order=2",
        "UPDATE spaces SET updated_at=X'0101000000000000000b'",
        "UPDATE spaces SET created_at=X'0101000000000000000b'",
        "UPDATE spaces SET visibility=1",
        "UPDATE spaces SET revision=revision+1",
        "UPDATE space_mappings SET mapping_revision=1",
        "UPDATE space_mappings SET provenance=1",
        "UPDATE profile_mappings SET mapping_revision=1",
        "UPDATE profile_mappings SET provenance=1",
        "UPDATE space_preferences SET text_value='day' WHERE key='theme'",
        "UPDATE space_preferences SET raw_number=X'01028000000000000000' WHERE key='opacity.light'",
        "UPDATE space_preferences SET text_value='changed' WHERE key='unknown'",
        "INSERT INTO spaces SELECT 'space.incognito.extra',profile_id,name,color_hex,icon_name,10,1,created_at,updated_at,0,0 FROM spaces WHERE local_id='local'",
        "INSERT INTO data_settings VALUES(1,0,0,0,0,NULL,NULL)",
    ] {
        let f = Fixture::new();
        add_space(&f);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let scan = complete_preview(&mut store, &proof, &private, &ark, 0);
        let a = store.issue_pairing_review(store.token(), &scan, 1).unwrap();
        let h = store.finish_pairing_review(a, inventory(), 2).unwrap();
        let choices = store
            .choose_pairing(store.token(), &h, space_choices(), 3)
            .unwrap();
        assert!(
            !store
                .pairing_choices(store.token(), &choices)
                .unwrap()
                .overwrites()
                .is_empty()
        );
        let fresh = complete_preview(&mut store, &proof, &private, &ark, 4);
        let a = store
            .issue_pairing_confirmation(store.token(), &choices, &fresh, 5)
            .unwrap();
        let c = store
            .finish_pairing_confirmation(a, inventory(), 6)
            .unwrap();
        f.connection().execute_batch(change).unwrap();
        let before = f.scan();
        assert!(
            store
                .validate_pairing_confirmation(store.token(), &c, 7)
                .is_err(),
            "{change}"
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn unrelated_bookmark_edits_preserve_consent_but_failed_authorization_checks_retire_it() {
    for change in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let scan = complete_preview(&mut store, &proof, &private, &ark, 0);
        let a = store.issue_pairing_review(store.token(), &scan, 1).unwrap();
        let h = store.finish_pairing_review(a, inventory(), 2).unwrap();
        let choices = choose(&mut store, &h, 3);
        let fresh = complete_preview(&mut store, &proof, &private, &ark, 4);
        let a = store
            .issue_pairing_confirmation(store.token(), &choices, &fresh, 5)
            .unwrap();
        let c = store
            .finish_pairing_confirmation(a, inventory(), 6)
            .unwrap();
        let mut edit = request(122, "Unrelated bookmark");
        edit.expected_revision = None;
        store.execute_at(store.token(), &edit, date()).unwrap();
        store
            .validate_pairing_confirmation(store.token(), &c, 7)
            .unwrap();
        let before = f.scan();
        store.failure = Some(Failure::Row);
        match change {
            0 => assert!(
                store
                    .issue_device_status(store.token(), OperationId::from_bytes([191; 16]))
                    .is_err()
            ),
            1 => assert!(
                store
                    .issue_key_read(store.token(), OperationId::from_bytes([21; 16]), &proof)
                    .is_err()
            ),
            _ => assert!(
                store
                    .cancel_key_operation(store.token(), OperationId::from_bytes([21; 16]))
                    .is_err()
            ),
        }
        store.failure = None;
        assert_eq!(f.scan(), before);
        assert!(
            store
                .validate_pairing_confirmation(store.token(), &c, 8)
                .is_err()
        );
        assert!(store.pairing_choices(store.token(), &choices).is_err());
    }
}

#[test]
fn inventory_deadlines_and_preview_age_are_checked_at_issue_response_and_use() {
    for stage in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let scan = complete_preview(&mut store, &proof, &private, &ark, 0);
        if stage == 0 {
            assert!(
                store
                    .issue_pairing_review(store.token(), &scan, 120_000)
                    .is_err()
            );
            continue;
        }
        let a = store.issue_pairing_review(store.token(), &scan, 1).unwrap();
        if stage == 1 {
            assert!(
                store
                    .finish_pairing_review(a, inventory(), 120_000)
                    .is_err()
            );
            continue;
        }
        let h = store.finish_pairing_review(a, inventory(), 2).unwrap();
        let choices = choose(&mut store, &h, 300_000);
        let too_early = complete_preview(&mut store, &proof, &private, &ark, 299_999);
        assert!(
            store
                .issue_pairing_confirmation(store.token(), &choices, &too_early, 300_001)
                .is_err()
        );
        let fresh = complete_preview(&mut store, &proof, &private, &ark, 300_005);
        let a = store
            .issue_pairing_confirmation(store.token(), &choices, &fresh, 300_006)
            .unwrap();
        if stage == 2 {
            assert!(
                store
                    .finish_pairing_confirmation(a, inventory(), 420_005)
                    .is_err()
            );
            continue;
        }
        let c = store
            .finish_pairing_confirmation(a, inventory(), 300_007)
            .unwrap();
        assert!(
            store
                .validate_pairing_confirmation(store.token(), &c, 420_005)
                .is_err()
        );
    }
}

#[test]
fn native_order_and_byte_exact_names_are_reviewed_even_when_display_would_match() {
    for change in 0..2 {
        let f = Fixture::new();
        f.connection().execute_batch("INSERT INTO profiles VALUES('Other','other-guid',NULL,NULL,NULL,0,0,0);UPDATE store_meta SET storage_commit_sequence=2").unwrap();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let scan = complete_preview(&mut store, &proof, &private, &ark, 0);
        let native = vec![
            NativeProfile {
                id: LocalProfileId::new("Default".into()).unwrap(),
                name: "Café".into(),
                device_only: false,
            },
            NativeProfile {
                id: LocalProfileId::new("Other".into()).unwrap(),
                name: "Other".into(),
                device_only: false,
            },
        ];
        let a = store.issue_pairing_review(store.token(), &scan, 1).unwrap();
        let h = store
            .finish_pairing_review(a, InventoryResult::Observed(native.clone()), 2)
            .unwrap();
        let choices = choose(&mut store, &h, 3);
        let fresh = complete_preview(&mut store, &proof, &private, &ark, 4);
        let a = store
            .issue_pairing_confirmation(store.token(), &choices, &fresh, 5)
            .unwrap();
        let mut changed = native;
        if change == 0 {
            changed.reverse();
        } else {
            changed[0].name = "Cafe\u{301}".into();
        }
        assert!(
            store
                .finish_pairing_confirmation(a, InventoryResult::Observed(changed), 6)
                .is_err()
        );
    }
}

#[test]
fn review_and_confirmation_capabilities_do_not_survive_remount_or_cross_account_delivery() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let (h, c, late);
    {
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let scan = complete_preview(&mut store, &proof, &private, &ark, 0);
        let a = store.issue_pairing_review(store.token(), &scan, 1).unwrap();
        h = store.finish_pairing_review(a, inventory(), 2).unwrap();
        let choices = choose(&mut store, &h, 3);
        let fresh = complete_preview(&mut store, &proof, &private, &ark, 4);
        let a = store
            .issue_pairing_confirmation(store.token(), &choices, &fresh, 5)
            .unwrap();
        c = store
            .finish_pairing_confirmation(a, inventory(), 6)
            .unwrap();
        late = store
            .issue_pairing_confirmation(store.token(), &choices, &fresh, 7)
            .unwrap();
    }
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(store.pairing_review(store.token(), &h).is_err());
    assert!(
        store
            .validate_pairing_confirmation(store.token(), &c, 8)
            .is_err()
    );
    assert!(
        store
            .finish_pairing_confirmation(late, inventory(), 8)
            .is_err()
    );
    let other = Fixture::new_named("other");
    let mut other_lock = locking::AccountLock::acquire(&other.dir).unwrap();
    let mut other_control = ControlStore::open(&mut other_lock, &other.identity).unwrap();
    let mut other_store = Store::open(&mut other_control, &other.path).unwrap();
    let (private, _, proof, ark) = setup(&mut other_store);
    let scan = complete_preview(&mut other_store, &proof, &private, &ark, 0);
    let a = other_store
        .issue_pairing_review(other_store.token(), &scan, 1)
        .unwrap();
    let current = other_store
        .finish_pairing_review(a, inventory(), 2)
        .unwrap();
    assert!(
        other_store
            .cancel_pairing_review(other_store.token(), &h)
            .is_err()
    );
    assert!(
        other_store
            .validate_pairing_confirmation(other_store.token(), &c, 8)
            .is_err()
    );
    assert!(
        other_store
            .pairing_review(other_store.token(), &current)
            .is_ok()
    );
}

#[test]
fn preferences_are_preserved_on_mount_and_wrong_types_or_orphans_are_refused() {
    for invalid in [
        None,
        Some(
            "UPDATE space_preferences SET text_value=NULL,raw_number=X'01010000000000000001' WHERE key='theme'",
        ),
        Some(
            "UPDATE space_preferences SET raw_number=NULL,text_value='0' WHERE key='opacity.light'",
        ),
        Some("UPDATE space_preferences SET space_id='absent'"),
        Some("UPDATE space_preferences SET key='' WHERE key='unknown'"),
    ] {
        let f = Fixture::new();
        add_space(&f);
        f.connection().execute_batch("INSERT INTO space_preferences VALUES('default-space','future-option','keep default namespace',NULL)").unwrap();
        if let Some(sql) = invalid {
            f.connection().execute_batch(sql).unwrap();
        }
        let before = f.scan();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        if invalid.is_some() {
            assert!(Store::open(&mut control, &f.path).is_err());
            assert_eq!(f.scan(), before);
            continue;
        }
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let snapshot = store
            .db
            .query_row(
                "SELECT raw_number FROM space_preferences WHERE key='opacity.light'",
                [],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .unwrap();
        let mut edit = request(123, "edit");
        edit.expected_revision = None;
        store.execute_at(store.token(), &edit, date()).unwrap();
        assert_eq!(
            snapshot,
            store
                .db
                .query_row(
                    "SELECT raw_number FROM space_preferences WHERE key='opacity.light'",
                    [],
                    |r| r.get::<_, Vec<u8>>(0)
                )
                .unwrap()
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT text_value FROM space_preferences WHERE key='unknown'",
                    [],
                    |r| r.get::<_, String>(0)
                )
                .unwrap(),
            "keep"
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn hidden_space_evidence_is_included_but_nonfinite_opacity_is_not_projected_as_a_default() {
    for malformed in [false, true] {
        let f = Fixture::new();
        add_space(&f);
        let db = f.connection();
        db.execute_batch("UPDATE spaces SET visibility=1").unwrap();
        if malformed {
            db.execute(
                "UPDATE space_preferences SET raw_number=? WHERE key='opacity.light'",
                [crate::values::RawNumberValue(
                    phi_core::numeric::RawNumber::Binary64(f64::NAN.to_bits()),
                )],
            )
            .unwrap();
        }
        drop(db);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let scan = complete_preview(&mut store, &proof, &private, &ark, 0);
        let before = f.scan();
        let a = store.issue_pairing_review(store.token(), &scan, 1).unwrap();
        let result = store.finish_pairing_review(a, inventory(), 2);
        if malformed {
            assert!(matches!(
                result,
                Err(Error::SpaceChoice(
                    phi_core::pairing::spaces::Error::InvalidOpacity
                ))
            ));
        } else {
            let h = result.unwrap();
            assert_eq!(
                store
                    .pairing_review(store.token(), &h)
                    .unwrap()
                    .spaces()
                    .locals
                    .len(),
                1
            );
        }
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn oversized_local_or_native_review_input_fails_without_changing_storage() {
    for local in [true, false] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let scan = complete_preview(&mut store, &proof, &private, &ark, 0);
        let huge = "x".repeat(16 * 1024 * 1024 + 1);
        if local {
            f.connection()
                .execute("UPDATE profiles SET display_name=?", [huge])
                .unwrap();
            let before = f.scan();
            assert!(matches!(
                store.issue_pairing_review(store.token(), &scan, 1),
                Err(Error::PairingReview(pairing_review::Refusal::TooLarge))
            ));
            assert_eq!(f.scan(), before);
        } else {
            let before = f.scan();
            let a = store.issue_pairing_review(store.token(), &scan, 1).unwrap();
            assert!(matches!(
                store.finish_pairing_review(
                    a,
                    InventoryResult::Observed(vec![NativeProfile {
                        id: LocalProfileId::new("Default".into()).unwrap(),
                        name: huge,
                        device_only: false
                    }]),
                    2
                ),
                Err(Error::PairingReview(pairing_review::Refusal::TooLarge))
            ));
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn changed_registry_evidence_requires_review_even_when_visible_entity_names_are_identical() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, proof, ark) = setup(&mut store);
    let scan = complete_preview(&mut store, &proof, &private, &ark, 0);
    let a = store.issue_pairing_review(store.token(), &scan, 1).unwrap();
    let h = store.finish_pairing_review(a, inventory(), 2).unwrap();
    let choices = choose(&mut store, &h, 3);
    let fresh = preview_named(
        &mut store,
        &proof,
        &private,
        &ark,
        4,
        "Changed envelope name",
    );
    assert_eq!(
        store
            .pairing_preview(store.token(), &fresh)
            .unwrap()
            .profiles()[0]
            .name
            .as_deref(),
        Some("Profile")
    );
    let before = f.scan();
    assert!(matches!(
        store.issue_pairing_confirmation(store.token(), &choices, &fresh, 5),
        Err(Error::PairingReview(pairing_review::Refusal::Changed))
    ));
    assert_eq!(f.scan(), before);
}

#[test]
fn a_local_or_control_read_error_during_refresh_retires_prior_consent_first() {
    for (action, control_failure) in [
        (0, false),
        (1, false),
        (2, false),
        (0, true),
        (1, true),
        (2, true),
        (3, true),
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let scan = complete_preview(&mut store, &proof, &private, &ark, 0);
        let a = store.issue_pairing_review(store.token(), &scan, 1).unwrap();
        let h = store.finish_pairing_review(a, inventory(), 2).unwrap();
        let choices = choose(&mut store, &h, 3);
        let fresh = complete_preview(&mut store, &proof, &private, &ark, 4);
        let a = store
            .issue_pairing_confirmation(store.token(), &choices, &fresh, 5)
            .unwrap();
        let c = store
            .finish_pairing_confirmation(a, inventory(), 6)
            .unwrap();
        let before = f.scan();
        let clock = store.control.state().unwrap();
        let fault = Connection::open(f.dir.join("control.sqlite")).unwrap();
        // Simulate independent data/control read failures without changing any
        // user row or clock. Restore the synthetic database before rechecking.
        if control_failure {
            fault
                .execute_batch("ALTER TABLE control_meta RENAME TO unavailable_control")
                .unwrap();
        } else {
            store.db.execute_batch("BEGIN").unwrap();
        }
        // With a transaction open on the Store's connection, the two refresh
        // issuers (actions 0 and 2) refuse with `UnsupportedState` before the
        // refresh starts and change no session state, so the prior consent
        // stays (A23, m4-fix-rg4). Re-selection and the control-store read
        // failures still retire it first.
        let a23 = !control_failure && action != 1;
        let result = match action {
            0 => store
                .issue_pairing_confirmation(store.token(), &choices, &fresh, 7)
                .map(drop),
            1 => store
                .choose_pairing(store.token(), &h, Choices::default(), 7)
                .map(drop),
            2 => store
                .issue_pairing_review(store.token(), &fresh, 7)
                .map(drop),
            _ => {
                store.cancel_pairing_review(store.token(), &h).unwrap();
                Ok(())
            }
        };
        if a23 {
            assert_eq!(result, Err(Error::UnsupportedState), "{action}");
        } else if action != 3 {
            assert!(result.is_err(), "{action}");
        }
        if control_failure {
            fault
                .execute_batch("ALTER TABLE unavailable_control RENAME TO control_meta")
                .unwrap();
        } else {
            store.db.execute_batch("ROLLBACK").unwrap();
        }
        assert_eq!(store.control.state().unwrap(), clock);
        assert_eq!(
            store
                .validate_pairing_confirmation(store.token(), &c, 8)
                .is_err(),
            !a23,
            "{action} control_failure={control_failure}"
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn preview_refresh_and_cancel_retire_confirmation_before_any_control_read_can_fail() {
    for cancel in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let scan = complete_preview(&mut store, &proof, &private, &ark, 0);
        let a = store.issue_pairing_review(store.token(), &scan, 1).unwrap();
        let h = store.finish_pairing_review(a, inventory(), 2).unwrap();
        let choices = choose(&mut store, &h, 3);
        let fresh = complete_preview(&mut store, &proof, &private, &ark, 4);
        let a = store
            .issue_pairing_confirmation(store.token(), &choices, &fresh, 5)
            .unwrap();
        let c = store
            .finish_pairing_confirmation(a, inventory(), 6)
            .unwrap();
        let before = f.scan();
        let fault = Connection::open(f.dir.join("control.sqlite")).unwrap();
        fault
            .execute_batch("ALTER TABLE control_meta RENAME TO unavailable_control")
            .unwrap();
        if cancel {
            store.cancel_pairing_preview(store.token(), &fresh).unwrap();
        } else {
            assert!(
                store
                    .start_pairing_preview(
                        store.token(),
                        OperationId::from_bytes([21; 16]),
                        &proof,
                        7
                    )
                    .is_err()
            );
        }
        fault
            .execute_batch("ALTER TABLE unavailable_control RENAME TO control_meta")
            .unwrap();
        assert!(
            store
                .validate_pairing_confirmation(store.token(), &c, 8)
                .is_err()
        );
        assert!(store.pairing_preview(store.token(), &fresh).is_err());
        assert_eq!(f.scan(), before);
    }
}
