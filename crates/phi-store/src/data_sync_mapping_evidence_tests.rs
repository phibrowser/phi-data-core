use super::*;
use phi_core::sync::profile_pause::Reason;

fn missing(store: &mut Store<'_, '_>, private: &DevicePrivateKey, proof: &DeviceAuthorization) {
    let h = start(store, private, proof, &[]);
    let a = next_read(store, &h);
    store
        .finish_profile_registration_key(a, 404, b"", private, 0)
        .unwrap();
    store.cancel_profile_discovery(store.token(), &h).unwrap();
    assert!(store.profile_mapping_pause(store.token()).unwrap().paused());
}
#[test]
fn confirmed_absence_holds_new_rounds_across_failed_passes_until_a_fresh_key_resolves_it() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &[]);
    missing(&mut store, &private, &proof);
    assert!(matches!(
        store.begin_sync_round(store.token(), domain(), &proof, &private, 0),
        Err(Error::SyncGate(round::Gate::MappingPaused))
    ));
    for status in [503, 500, 408] {
        let h = start(&mut store, &private, &proof, &[]);
        let a = next_read(&mut store, &h);
        store
            .finish_profile_registration_key(a, status, b"", &private, 0)
            .unwrap();
        assert!(matches!(
            store
                .next_profile_registration_review(store.token(), &h, 0)
                .unwrap(),
            register::Work::Blocked
        ));
        assert_eq!(
            store.profile_mapping_pause(store.token()).unwrap().reason(),
            Some(Reason::Retrying)
        );
    }
    let h = start(&mut store, &private, &proof, &[]);
    let a = next_read(&mut store, &h);
    assert!(
        store
            .finish_profile_registration_key(a, 200, b"malformed JSON", &private, 0)
            .is_err()
    );
    assert_eq!(
        store.profile_mapping_pause(store.token()).unwrap().reason(),
        Some(Reason::NeedsAttention)
    );
    let h = start(&mut store, &private, &proof, &[]);
    let a = next_read(&mut store, &h);
    let body = key(&store, &private, &proof, a.profile().as_str(), Some(true));
    store
        .finish_profile_registration_key(a, 200, &body, &private, 0)
        .unwrap();
    assert!(matches!(
        store
            .next_profile_registration_review(store.token(), &h, 0)
            .unwrap(),
        register::Work::Done
    ));
    assert!(!store.profile_mapping_pause(store.token()).unwrap().paused());
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"resolved", false, &[])).unwrap();
}

#[test]
fn failed_registry_or_incomplete_inventory_cannot_erase_a_prior_404() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    missing(&mut store, &private, &proof);
    for complete in [false, true] {
        let a = store
            .begin_profile_registration_review(store.token(), domain(), &proof, &private, 0)
            .unwrap();
        if complete {
            let a = store
                .finish_profile_registration_inventory(a, inventory(), 0)
                .unwrap();
            assert_eq!(
                store.finish_profile_registration_list(a, 503, b"", 0),
                Err(Error::SyncHttp(503))
            );
        } else {
            assert!(
                store
                    .finish_profile_registration_inventory(a, InventoryResult::Observed(vec![]), 0)
                    .is_err()
            );
        }
        assert!(store.profile_mapping_pause(store.token()).unwrap().paused());
    }
    // Registry omission without a direct lookup is not evidence of absence.
    let f2 = Fixture::new();
    let mut lock2 = locking::AccountLock::acquire(&f2.dir).unwrap();
    let mut control2 = ControlStore::open(&mut lock2, &f2.identity).unwrap();
    let mut store2 = Store::open(&mut control2, &f2.path).unwrap();
    let (private2, proof2) = paired(&mut store2);
    let h = start(&mut store2, &private2, &proof2, &[]);
    store2.cancel_profile_discovery(store2.token(), &h).unwrap();
    assert!(
        !store2
            .profile_mapping_pause(store2.token())
            .unwrap()
            .paused()
    );
}

#[test]
fn mapping_evidence_follows_identity_not_name_revision_and_old_reads_cannot_replace_it() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    missing(&mut store, &private, &proof);
    store.db.execute("UPDATE profiles SET display_name='Renamed',revision=revision+1 WHERE local_id='Default'",[]).unwrap();
    assert!(store.profile_mapping_pause(store.token()).unwrap().paused());
    let h = start(&mut store, &private, &proof, &[]);
    let late = next_read(&mut store, &h);
    let body = key(
        &store,
        &private,
        &proof,
        late.profile().as_str(),
        Some(true),
    );
    let h = start(&mut store, &private, &proof, &[]);
    let current = next_read(&mut store, &h);
    assert_eq!(
        store.finish_profile_registration_key(late, 200, &body, &private, 0),
        Err(Error::StaleSession)
    );
    assert!(store.profile_mapping_pause(store.token()).unwrap().paused());
    store
        .finish_profile_registration_key(current, 503, b"", &private, 0)
        .unwrap();
    store.db.execute("UPDATE profile_mappings SET mapping_revision=mapping_revision+1 WHERE local_id='Default'",[]).unwrap();
    assert!(!store.profile_mapping_pause(store.token()).unwrap().paused());
}

#[test]
fn successful_mapping_replacement_clears_only_the_old_identity_evidence() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, op) = reserve(&mut store, &private, &proof);
    assert!(store.profile_mapping_pause(store.token()).unwrap().paused());
    ready_key(&mut store, &private, &proof, &op);
    complete(&mut store, &private, &h);
    assert!(!store.profile_mapping_pause(store.token()).unwrap().paused());
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"new-mapping", false, &[])).unwrap();
}
