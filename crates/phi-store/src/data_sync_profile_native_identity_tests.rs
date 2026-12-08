use super::*;

fn identity() -> native::Outcome {
    native::Outcome::CreatedIncarnation {
        local: LocalProfileId::new("Profile 1".into()).unwrap(),
        incarnation: [81; 32],
    }
}
fn prepare(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> native::Attempt {
    prepare_in_round(store, private, proof).1
}
fn prepare_in_round(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> (sync::profiles::Handle, native::Attempt) {
    drain(store, private, proof, &["a"]);
    let h = reserve(store, private, proof);
    ready_key(store, private, proof);
    names(store, &h, private);
    let a = store
        .issue_profile_claim_create(&h, operation(), private, 0)
        .unwrap();
    (h, a)
}

#[test]
fn native_identity_exact_creation_receipt_survives_restart_and_cannot_be_changed_or_downgraded() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let old = prepare(&mut store, &private, &proof);
    assert_eq!(old.request().incarnation, None);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(matches!(
        store.finish_profile_claim_create(old, identity()),
        Err(Error::StaleSession)
    ));
    let a = store
        .lookup_profile_claim_create(store.token(), operation())
        .unwrap();
    assert!(a.is_lookup());
    let exact = store.finish_profile_claim_create(a, identity()).unwrap();
    assert_eq!(exact.stage, Stage::Created);
    assert_eq!(exact.incarnation, Some([81; 32]));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(effect(&store), exact);
    for wrong in [
        native::Outcome::Created(exact.local.clone().unwrap()),
        native::Outcome::CreatedIncarnation {
            local: exact.local.clone().unwrap(),
            incarnation: [82; 32],
        },
        native::Outcome::CreatedIncarnation {
            local: LocalProfileId::new("Other".into()).unwrap(),
            incarnation: [81; 32],
        },
    ] {
        let a = store
            .lookup_profile_claim_create(store.token(), operation())
            .unwrap();
        assert!(store.finish_profile_claim_create(a, wrong).is_err());
        assert_eq!(effect(&store), exact);
    }
    let a = store
        .lookup_profile_claim_create(store.token(), operation())
        .unwrap();
    assert_eq!(
        store.finish_profile_claim_create(a, identity()).unwrap(),
        exact
    );
}

#[test]
fn native_identity_receipt_faults_keep_unknown_or_exact_created_without_second_dispatch() {
    for failure in [
        Some(Failure::Row),
        Some(Failure::Sequence),
        Some(Failure::Commit),
        None,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let a = prepare(&mut store, &private, &proof);
        let before = f.scan();
        store.failure = failure;
        if failure.is_none() {
            store.db.execute_batch("CREATE TEMP TRIGGER identity_abort BEFORE UPDATE ON host_effects WHEN NEW.kind=3 AND NEW.stage=3 BEGIN SELECT RAISE(ABORT,'synthetic identity receipt failure'); END").unwrap();
        }
        assert!(store.finish_profile_claim_create(a, identity()).is_err());
        if failure != Some(Failure::Commit) {
            assert_eq!(before, f.scan());
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let current = effect(&store);
        assert_eq!(
            current.incarnation,
            if failure == Some(Failure::Commit) {
                Some([81; 32])
            } else {
                None
            }
        );
        let a = store
            .lookup_profile_claim_create(store.token(), operation())
            .unwrap();
        assert!(a.is_lookup());
        let done = store.finish_profile_claim_create(a, identity()).unwrap();
        assert_eq!(done.incarnation, Some([81; 32]));
        assert_eq!(done.stage, Stage::Created);
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}

#[test]
fn native_identity_gone_preserves_the_bound_incarnation_and_never_revives_creation() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let a = prepare(&mut store, &private, &proof);
    let created = store.finish_profile_claim_create(a, identity()).unwrap();
    let a = store
        .lookup_profile_claim_create(store.token(), operation())
        .unwrap();
    let gone = store
        .finish_profile_claim_create(a, native::Outcome::Gone(created.local.unwrap()))
        .unwrap();
    assert_eq!(gone.stage, Stage::Gone);
    assert_eq!(gone.incarnation, Some([81; 32]));
    let response: Vec<u8> = store
        .db
        .query_row("SELECT response FROM host_effects WHERE kind=3", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(response[0], 4);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(effect(&store), gone);
    let a = store
        .lookup_profile_claim_create(store.token(), operation())
        .unwrap();
    assert!(a.is_lookup());
    assert!(store.finish_profile_claim_create(a, identity()).is_err());
    let a = store
        .lookup_profile_claim_create(store.token(), operation())
        .unwrap();
    assert_eq!(
        store
            .finish_profile_claim_create(a, native::Outcome::Gone(gone.local.clone().unwrap()))
            .unwrap(),
        gone
    );
}

#[test]
fn native_identity_wrong_format_and_modified_receipts_refuse_mount_without_rewriting() {
    for sql in [
        "UPDATE host_effects SET response=substr(response,1,length(response)-1) WHERE kind=3",
        "UPDATE host_effects SET response=CAST(response || x'00' AS BLOB) WHERE kind=3",
        "UPDATE host_effects SET response=CAST(x'01' || substr(response,2) AS BLOB) WHERE kind=3",
        "UPDATE host_effects SET response=CAST(substr(response,1,length(response)-1) || x'00' AS BLOB) WHERE kind=3",
        "UPDATE host_effects SET request=CAST('phi-runtime-profile-native-v1' || char(0) || substr(request,31) AS BLOB) WHERE kind=3",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let a = prepare(&mut store, &private, &proof);
        store.finish_profile_claim_create(a, identity()).unwrap();
        store.db.execute_batch(sql).unwrap();
        let before = f.scan();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(before, f.scan());
    }
}

#[test]
fn native_identity_completion_and_local_retention_preserve_the_original_receipt() {
    use sync::profiles::claims::{Phase, completion, retention};
    for retain in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (h, a) = prepare_in_round(&mut store, &private, &proof);
        let exact = store.finish_profile_claim_create(a, identity()).unwrap();
        let mut rows = native_inventory();
        rows.push(NativeProfile {
            id: exact.local.clone().unwrap(),
            name: exact.name.clone().unwrap(),
            device_only: false,
        });
        if retain {
            let retention::Work::Observe(a) = store
                .issue_profile_claim_retention(store.token(), operation())
                .unwrap()
            else {
                panic!()
            };
            store
                .finish_profile_claim_retention(a, InventoryResult::Observed(rows))
                .unwrap();
        } else {
            let completion::Work::Observe(a) = store
                .issue_profile_claim_completion(store.token(), &h, operation(), &private, 0)
                .unwrap()
            else {
                panic!()
            };
            store
                .finish_profile_claim_completion(a, InventoryResult::Observed(rows), &private, 0)
                .unwrap();
        }
        assert_eq!(
            store
                .inspect_profile_claim(store.token(), operation())
                .unwrap()
                .unwrap()
                .phase,
            if retain {
                Phase::RetainedLocal
            } else {
                Phase::Completed
            }
        );
        assert_eq!(effect(&store), exact);
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(effect(&store), exact);
    }
}
