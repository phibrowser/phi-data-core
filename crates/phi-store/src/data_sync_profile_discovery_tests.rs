use super::*;
use base64::Engine;
use phi_core::sync::profiles::{Error as PolicyError, Target};
use sync::profiles::{Handle, KeyAttempt, Work};
#[path = "data_sync_profile_claim_tests.rs"]
mod claims_tests;
#[path = "data_sync_profile_registration_tests.rs"]
mod register_tests;

fn inventory() -> InventoryResult {
    InventoryResult::Observed(vec![NativeProfile {
        id: LocalProfileId::new("Default".into()).unwrap(),
        name: "Local".into(),
        device_only: false,
    }])
}
fn drain(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    ids: &[&str],
) {
    let h = begin(store, private, proof);
    let entries: Vec<_> = ids
        .iter()
        .map(|id| {
            metadata_tests::arrival(1, &metadata_tests::profile(id, &format!("Entity {id}"), 10))
        })
        .collect();
    finish(store, &h, private, &page(b"discover", false, &entries)).unwrap();
    store.end_sync_round(store.token(), &h, 0).unwrap();
}
fn list(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    ids: &[&str],
    now: u64,
) -> Handle {
    let a = store
        .begin_profile_discovery(store.token(), domain(), proof, private, now)
        .unwrap();
    let handle = a.handle().clone();
    let a = store
        .finish_profile_discovery_inventory(a, inventory(), now)
        .unwrap();
    assert_eq!(a.path(), "/keys/v1/profiles");
    let body = serde_json::to_vec(
        &ids.iter()
            .map(|id| serde_json::json!({"profile_uuid":id}))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    store
        .finish_profile_discovery_list(a, 200, &body, now)
        .unwrap();
    handle
}
fn read(store: &mut Store<'_, '_>, handle: &Handle, now: u64) -> KeyAttempt {
    match store
        .next_profile_discovery(store.token(), handle, now)
        .unwrap()
    {
        Work::Read(a) => a,
        _ => panic!("expected read"),
    }
}
fn key(
    store: &Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    id: &str,
    default: Option<bool>,
) -> Vec<u8> {
    let ark = store
        .open_authorized_ark(store.token(), proof, private)
        .unwrap();
    let body = profiles::seal(
        &SymmetricKey::from_bytes(&[72; 32]).unwrap(),
        "Envelope name",
        default,
        &ark,
    )
    .unwrap();
    serde_json::to_vec(&serde_json::json!({"profile_uuid":id,"profile_key_envelope":base64::engine::general_purpose::STANDARD.encode(body)})).unwrap()
}

#[test]
fn discovery_requires_real_drain_inventory_and_current_account_without_granting_a_writer() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    assert!(matches!(
        store.begin_profile_discovery(store.token(), domain(), &proof, &private, 0),
        Err(Error::RecoveryRequired)
    ));
    let h = begin(&mut store, &private, &proof);
    assert!(matches!(
        store.begin_profile_discovery(store.token(), domain(), &proof, &private, 0),
        Err(Error::Busy)
    ));
    finish(&mut store, &h, &private, &page(b"drain", false, &[])).unwrap();
    store.end_sync_round(store.token(), &h, 0).unwrap();
    let before = header(&store.db).unwrap();
    for result in [
        InventoryResult::Unavailable,
        InventoryResult::Observed(vec![]),
    ] {
        let a = store
            .begin_profile_discovery(store.token(), domain(), &proof, &private, 0)
            .unwrap();
        assert!(
            store
                .finish_profile_discovery_inventory(a, result, 0)
                .is_err()
        );
    }
    let handle = list(&mut store, &private, &proof, &[], 0);
    assert!(matches!(
        store.begin_sync_round(store.token(), domain(), &proof, &private, 0),
        Err(Error::Busy)
    ));
    assert!(matches!(
        store
            .next_profile_discovery(store.token(), &handle, 0)
            .unwrap(),
        Work::Done
    ));
    assert_eq!(header(&store.db).unwrap(), before);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM host_effects", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    // Merely inspecting a new list cannot modify enrollment, mapping or cursors.
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM profile_mappings", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn discovery_uses_actual_live_cursors_decrypts_keys_and_caps_deferred_claims() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a", "b", "c", "d"]);
    let mapped = metadata_tests::mapped(&store).0;
    let before = header(&store.db).unwrap();
    let handle = list(
        &mut store,
        &private,
        &proof,
        &[&mapped, "d", "b", "a", "c", "registry-only"],
        0,
    );
    for id in ["a", "b", "c"] {
        let a = read(&mut store, &handle, 0);
        assert_eq!(a.profile().as_str(), id);
        assert_eq!(a.path(), format!("/keys/v1/profiles/{id}"));
        let body = key(&store, &private, &proof, id, Some(false));
        store
            .finish_profile_discovery_key(a, 200, &body, &private, 0)
            .unwrap();
        let Work::Compare(a) = store
            .next_profile_discovery(store.token(), &handle, 0)
            .unwrap()
        else {
            panic!("compare")
        };
        assert_eq!(a.name(), format!("Entity {id}"));
        assert_eq!(a.locals().len(), 1);
        let claim = store
            .finish_profile_discovery_names(a, &[false], inventory(), 0)
            .unwrap();
        assert_eq!(claim.profile().as_str(), id);
        assert_eq!(claim.target(), &Target::Create);
        assert!(matches!(
            store
                .next_profile_discovery(store.token(), &handle, 0)
                .unwrap(),
            Work::Wait(None)
        ));
        store.defer_profile_discovery_claim(claim, 0).unwrap();
    }
    assert!(matches!(
        store
            .next_profile_discovery(store.token(), &handle, 0)
            .unwrap(),
        Work::Done
    ));
    assert_eq!(header(&store.db).unwrap(), before);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM profile_mappings", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM host_effects", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn scan_timeout_closes_default_and_late_unauthorized_response_cannot_revoke_current_device() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    let entries = [
        metadata_tests::arrival(1, &metadata_tests::profile("a", "Local", 10)),
        metadata_tests::arrival(1, &metadata_tests::profile("b", "Account default", 10)),
    ];
    finish(
        &mut store,
        &h,
        &private,
        &page(b"discover", false, &entries),
    )
    .unwrap();
    store.end_sync_round(store.token(), &h, 0).unwrap();
    // The retained Default mapping is absent from this successful registry list.
    let handle = list(&mut store, &private, &proof, &["a", "b"], 0);
    let a = read(&mut store, &handle, 0);
    let late = read(&mut store, &handle, 0);
    let body = key(&store, &private, &proof, "a", None);
    store
        .finish_profile_discovery_key(a, 200, &body, &private, 0)
        .unwrap();
    assert!(matches!(
        store
            .next_profile_discovery(store.token(), &handle, 0)
            .unwrap(),
        Work::Wait(Some(10_000))
    ));
    // Deadline validation must happen before interpreting 401 or malformed bytes.
    assert_eq!(
        store.finish_profile_discovery_key(late, 401, b"invalid", &private, 10_000),
        Err(Error::SyncProfiles(PolicyError::Stale))
    );
    store
        .validate_device_authorization(store.token(), &proof)
        .unwrap();
    let Work::Compare(a) = store
        .next_profile_discovery(store.token(), &handle, 10_000)
        .unwrap()
    else {
        panic!("compare")
    };
    let claim = store
        .finish_profile_discovery_names(a, &[true], inventory(), 10_000)
        .unwrap();
    assert_eq!(claim.target(), &Target::Create);
    store.defer_profile_discovery_claim(claim, 10_000).unwrap();
    assert!(matches!(
        store
            .next_profile_discovery(store.token(), &handle, 10_000)
            .unwrap(),
        Work::Done
    ));
}

#[test]
fn malformed_current_evidence_and_changed_native_comparisons_cannot_produce_claims() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    for wrong in [false, true] {
        let h = list(&mut store, &private, &proof, &["a"], 0);
        let a = read(&mut store, &h, 0);
        let body = if wrong {
            key(&store, &private, &proof, "different", None)
        } else {
            b"malformed".to_vec()
        };
        assert!(matches!(
            store.finish_profile_discovery_key(a, 200, &body, &private, 0),
            Err(Error::ProfileRegistry(_))
        ));
        assert!(matches!(
            store.next_profile_discovery(store.token(), &h, 0),
            Err(Error::StaleSession)
        ));
        store
            .validate_device_authorization(store.token(), &proof)
            .unwrap();
    }
    for changed in [false, true] {
        let h = list(&mut store, &private, &proof, &["a"], 0);
        let a = read(&mut store, &h, 0);
        let body = key(&store, &private, &proof, "a", None);
        store
            .finish_profile_discovery_key(a, 200, &body, &private, 0)
            .unwrap();
        let Work::Compare(a) = store.next_profile_discovery(store.token(), &h, 0).unwrap() else {
            panic!("compare")
        };
        let (names, inventory) = if changed {
            (
                &[false][..],
                InventoryResult::Observed(vec![NativeProfile {
                    id: LocalProfileId::new("Default".into()).unwrap(),
                    name: "Changed externally".into(),
                    device_only: false,
                }]),
            )
        } else {
            (&[][..], inventory())
        };
        let error = store
            .finish_profile_discovery_names(a, names, inventory, 0)
            .unwrap_err();
        assert_eq!(
            error,
            Error::SyncProfiles(if changed {
                PolicyError::Stale
            } else {
                PolicyError::InvalidEvidence
            })
        );
        assert!(matches!(
            store.next_profile_discovery(store.token(), &h, 0),
            Err(Error::StaleSession)
        ));
    }
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM host_effects", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn current_unauthorized_reads_revoke_but_reopened_callbacks_do_not() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let h = list(&mut store, &private, &proof, &["a"], 0);
    let a = read(&mut store, &h, 0);
    assert_eq!(
        store.finish_profile_discovery_key(a, 401, b"", &private, 0),
        Err(Error::RecoveryRequired)
    );
    assert_eq!(
        store.validate_device_authorization(store.token(), &proof),
        Err(Error::StaleSession)
    );
    let proof = fresh(&mut store, &private);
    let h = list(&mut store, &private, &proof, &["a"], 0);
    let late = read(&mut store, &h, 0);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let current = list(&mut store, &private, &proof, &[], 0);
    assert_eq!(
        store.finish_profile_discovery_key(late, 401, b"", &private, u64::MAX),
        Err(Error::StaleSession)
    );
    store
        .validate_device_authorization(store.token(), &proof)
        .unwrap();
    assert!(matches!(
        store
            .next_profile_discovery(store.token(), &current, 0)
            .unwrap(),
        Work::Done
    ));
}

#[test]
fn refresh_domain_read_and_changed_local_revision_retire_discovery_without_effects() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let old = list(&mut store, &private, &proof, &["a"], 0);
    let old_read = read(&mut store, &old, 0);
    let current = list(&mut store, &private, &proof, &["a"], 0);
    assert_eq!(
        store.finish_profile_discovery_key(old_read, 401, b"", &private, u64::MAX),
        Err(Error::StaleSession)
    );
    store
        .validate_device_authorization(store.token(), &proof)
        .unwrap();
    let current_read = read(&mut store, &current, 0);
    let _domain_refresh = store
        .issue_key_read(store.token(), domain(), &proof)
        .unwrap();
    assert_eq!(
        store.finish_profile_discovery_key(current_read, 401, b"", &private, 0),
        Err(Error::StaleSession)
    );
    let proof = fresh(&mut store, &private);
    let handle = list(&mut store, &private, &proof, &["a"], 0);
    let a = read(&mut store, &handle, 0);
    store
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE profiles SET display_name='Changed' WHERE local_id='Default'",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        store.finish_profile_discovery_key(a, 401, b"", &private, 0),
        Err(Error::StaleSession)
    );
    store
        .validate_device_authorization(store.token(), &proof)
        .unwrap();
}

/// The comparison of names in a discovery on a device that keeps a
/// device-only Profile (`docs/sync-design.md`, "Device-only Profiles"): the
/// host answers with its whole native list, the device-only Profile
/// included, as every native list carries it. The names step reads the
/// list through the account's view, as the inventory step of the same
/// discovery does, so the comparison holds and the claim is made. The
/// device-only Profile is never offered for adoption, whatever its name.
#[test]
fn a_device_only_profile_in_the_hosts_list_leaves_the_comparison_of_names_valid() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    // The device-only Profile has the name of the account's Profile.
    let whole = vec![
        NativeProfile {
            id: LocalProfileId::new("Default".into()).unwrap(),
            name: "Local".into(),
            device_only: false,
        },
        NativeProfile {
            id: LocalProfileId::new("Profile 7".into()).unwrap(),
            name: "Entity a".into(),
            device_only: true,
        },
    ];
    store
        .reconcile_native_profiles(store.token(), &whole)
        .unwrap();
    let a = store
        .begin_profile_discovery(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    let handle = a.handle().clone();
    let a = store
        .finish_profile_discovery_inventory(a, InventoryResult::Observed(whole.clone()), 0)
        .unwrap();
    store
        .finish_profile_discovery_list(a, 200, br#"[{"profile_uuid":"a"}]"#, 0)
        .unwrap();
    let a = read(&mut store, &handle, 0);
    let body = key(&store, &private, &proof, "a", Some(false));
    store
        .finish_profile_discovery_key(a, 200, &body, &private, 0)
        .unwrap();
    let Work::Compare(a) = store
        .next_profile_discovery(store.token(), &handle, 0)
        .unwrap()
    else {
        panic!("compare")
    };
    assert_eq!(a.name(), "Entity a");
    // Only the ordinary Profile is compared.
    assert_eq!(a.locals().len(), 1);
    let claim = store
        .finish_profile_discovery_names(a, &[false], InventoryResult::Observed(whole), 0)
        .unwrap();
    assert_eq!(claim.profile().as_str(), "a");
    assert_eq!(claim.target(), &Target::Create);
}
