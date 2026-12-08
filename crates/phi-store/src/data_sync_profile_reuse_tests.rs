use super::*;

fn created(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> native::Effect {
    let h = reserve(store, private, proof);
    ready_key(store, private, proof);
    names(store, &h, private);
    let a = store
        .issue_profile_claim_create(&h, operation(), private, 0)
        .unwrap();
    store
        .finish_profile_claim_create(
            a,
            native::Outcome::Created(LocalProfileId::new("Profile 1".into()).unwrap()),
        )
        .unwrap()
}
fn rows(twin: bool) -> Vec<NativeProfile> {
    let mut rows = native_inventory();
    if twin {
        rows.push(NativeProfile {
            id: LocalProfileId::new("Twin".into()).unwrap(),
            name: "Name twin".into(),
            device_only: false,
        })
    }
    rows.push(NativeProfile {
        id: LocalProfileId::new("Profile 1".into()).unwrap(),
        name: "Created local name".into(),
        device_only: false,
    });
    rows
}
fn proposal_with_receipt(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    twin: bool,
) -> (Handle, sync::profiles::Claim) {
    let a = store
        .begin_profile_discovery(store.token(), domain(), proof, private, 0)
        .unwrap();
    let h = a.handle().clone();
    let lookup = store
        .lookup_profile_claim_create(store.token(), operation())
        .unwrap();
    store
        .finish_profile_claim_create(
            lookup,
            native::Outcome::Created(LocalProfileId::new("Profile 1".into()).unwrap()),
        )
        .unwrap();
    let a = store
        .finish_profile_discovery_inventory(a, InventoryResult::Observed(rows(twin)), 0)
        .unwrap();
    let mapped = metadata_tests::mapped(store).0;
    let body = serde_json::to_vec(&vec![
        serde_json::json!({"profile_uuid":mapped}),
        serde_json::json!({"profile_uuid":"a"}),
    ])
    .unwrap();
    store
        .finish_profile_discovery_list(a, 200, &body, 0)
        .unwrap();
    let a = read(store, &h, 0);
    let body = key(store, private, proof, "a", Some(false));
    store
        .finish_profile_discovery_key(a, 200, &body, private, 0)
        .unwrap();
    let Work::Compare(a) = store.next_profile_discovery(store.token(), &h, 0).unwrap() else {
        panic!("compare")
    };
    let flags = vec![true; a.locals().len()];
    let claim = store
        .finish_profile_discovery_names(a, &flags, InventoryResult::Observed(rows(twin)), 0)
        .unwrap();
    (h, claim)
}

#[test]
fn retained_created_identity_requires_current_host_proof_before_inventory_admission() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let original = created(&mut store, &private, &proof);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    assert_eq!(
        store.profile_claim_creations(store.token()).unwrap(),
        vec![original.clone()]
    );
    let a = store
        .begin_profile_discovery(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    assert!(
        store
            .finish_profile_discovery_inventory(a, InventoryResult::Observed(rows(false)), 0)
            .is_err()
    );
    let (h, claim) = proposal_with_receipt(&mut store, &private, &proof, false);
    assert_eq!(
        claim.target(),
        &Target::ReuseCreated(LocalProfileId::new("Profile 1".into()).unwrap())
    );
    let before = header(&store.db).unwrap();
    let op = store.reserve_profile_claim(claim, operation(), 0).unwrap();
    assert_eq!(header(&store.db).unwrap(), before);
    assert_eq!(op.native_effect, Some(original.effect));
    assert!(
        store
            .open_key_payload(store.token(), op.key_operation, &proof, &private)
            .is_err()
    );
    ready_key(&mut store, &private, &proof);
    assert!(
        store
            .issue_profile_claim_create(&h, operation(), &private, 0)
            .is_err()
    );
    assert_eq!(
        store
            .inspect_profile_claim_native(store.token(), operation())
            .unwrap(),
        original
    );
    assert_eq!(metadata_tests::mapped(&store).0, "account-default");
}

#[test]
fn created_reuse_precedes_a_name_twin_and_cannot_be_rebound_to_another_parent() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    created(&mut store, &private, &proof);
    store.commit_lifecycle(|db| {db.execute("INSERT INTO profiles(local_id,guid,display_name,availability,revision,scope) VALUES('Twin','twin-guid','Name twin',0,?,0)",[header(db)?.0+1])?;Ok(())}).unwrap();
    let (_, claim) = proposal_with_receipt(&mut store, &private, &proof, true);
    assert_eq!(
        claim.target(),
        &Target::ReuseCreated(LocalProfileId::new("Profile 1".into()).unwrap())
    );
    let parent = store
        .profile_claim_for_remote(store.token(), claim.profile())
        .unwrap()
        .unwrap();
    assert_eq!(parent.operation, operation());
    assert_eq!(
        store.reserve_profile_claim(claim, OperationId::from_bytes([210; 16]), 0),
        Err(Error::OperationIdConflict)
    );
    let (_, claim) = proposal_with_receipt(&mut store, &private, &proof, true);
    assert_eq!(
        store.reserve_profile_claim(claim, operation(), 0).unwrap(),
        parent
    );
    assert_eq!(
        store.profile_claim_creations(store.token()).unwrap().len(),
        1
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn refreshing_a_created_receipt_to_unresolved_invalidates_an_issued_reuse_proposal() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let original = created(&mut store, &private, &proof);
    let (_, claim) = proposal_with_receipt(&mut store, &private, &proof, false);
    let a = store
        .lookup_profile_claim_create(store.token(), operation())
        .unwrap();
    store
        .finish_profile_claim_create(a, native::Outcome::Unresolved)
        .unwrap();
    let before = header(&store.db).unwrap();
    assert!(store.reserve_profile_claim(claim, operation(), 0).is_err());
    assert_eq!(header(&store.db).unwrap(), before);
    assert_eq!(
        store
            .inspect_profile_claim_native(store.token(), operation())
            .unwrap(),
        original
    );
}
