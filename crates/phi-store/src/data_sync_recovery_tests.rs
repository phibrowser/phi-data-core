use super::*;

fn fresh_key(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    key: u8,
) -> DeviceAuthorization {
    let draft = store
        .inspect_bootstrap(store.token(), registration_tests::bootstrap())
        .unwrap()
        .unwrap()
        .draft;
    let (proof, ark) = registration_tests::authorize(store, &draft, private);
    let body = profiles::seal(
        &SymmetricKey::from_bytes(&[key; 32]).unwrap(),
        "phi",
        None,
        &ark,
    )
    .unwrap();
    let a = store
        .issue_key_read(store.token(), domain(), &proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&body), private)
        .unwrap();
    proof
}
fn held(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM unreadable_arrivals WHERE disposition=0",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
fn newer_readable_settings_resolve_old_failures_and_late_old_deletions_without_dropping_bytes() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let tag = merge::client_tag_hash("phi-settings");
    let old = entity(&tag, 1, false, b"unreadable");
    let tombstone = entity(&tag, 2, true, b"");
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"old", false, &[old.clone(), tombstone.clone()]),
    )
    .unwrap();
    assert_eq!(held(&store), 0);
    let plain = payload([("new-future-key", SettingValue::string("keep", 50))]);
    let live = incoming(3, &plain);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"new", false, std::slice::from_ref(&live)),
    )
    .unwrap();
    for entries in [
        vec![tombstone.clone()],
        vec![old.clone()],
        vec![live.clone()],
    ] {
        let h = begin(&mut store, &private, &proof);
        finish(&mut store, &h, &private, &page(b"late", false, &entries)).unwrap();
        assert_eq!(held(&store), 0);
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM unmatched_tombstones", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(cursor(&store).0, 3);
    }
    let evidence: Vec<Vec<u8>> = store
        .db
        .prepare("SELECT envelope FROM unreadable_arrivals")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for raw in [old, tombstone, live] {
        assert!(
            evidence
                .iter()
                .any(|e| e.windows(raw.len()).any(|v| v == raw))
        );
    }
    // A later unreadable version installs a new gate; historical success cannot
    // authorize overwriting content that the current key cannot interpret.
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"later", false, &[entity(&tag, 4, false, b"future")]),
    )
    .unwrap();
    assert_eq!(held(&store), 1);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn key_change_replays_once_and_retries_retained_ciphertext_even_on_an_empty_server_page() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let plain = payload([("new-future-key", SettingValue::string("retained", 50))]);
    let ciphertext =
        phi_core::keys::seal_symmetric(&plain, &SymmetricKey::from_bytes(&[35; 32]).unwrap())
            .unwrap();
    let raw = entity(
        &merge::client_tag_hash("phi-settings"),
        1,
        false,
        &ciphertext,
    );
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"held", false, std::slice::from_ref(&raw)),
    )
    .unwrap();
    assert_eq!(held(&store), 1);
    let h = begin(&mut store, &private, &proof);
    let a = store.issue_sync_pull(store.token(), &h).unwrap();
    assert_eq!(
        a.body(),
        phi_core::wire::updates::request(b"held", "birthday").unwrap()
    );
    store.fail_sync_pull(a).unwrap();
    let proof = fresh_key(&mut store, &private, 35);
    let h = begin(&mut store, &private, &proof);
    assert!(
        sync::read_state(&store.db)
            .unwrap()
            .unwrap()
            .replay_in_progress
    );
    let a = store.issue_sync_pull(store.token(), &h).unwrap();
    assert_eq!(
        a.body(),
        phi_core::wire::updates::request(b"", "birthday").unwrap()
    );
    store
        .finish_sync_pull(
            a,
            HttpResponse {
                headers: &[],
                received: ReceivedAt {
                    wall_ms: 2000,
                    monotonic_ms: 0,
                },
                status: 200,
                body: &page(b"recovered", false, &[]),
            },
            &private,
        )
        .unwrap();
    assert_eq!(held(&store), 0);
    assert_eq!(cursor(&store).1, plain);
    let generation = sync::read_state(&store.db)
        .unwrap()
        .unwrap()
        .replay_generation;
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh_key(&mut store, &private, 35);
    let h = begin(&mut store, &private, &proof);
    assert_eq!(
        sync::read_state(&store.db)
            .unwrap()
            .unwrap()
            .replay_generation,
        generation
    );
    finish(&mut store, &h, &private, &page(b"steady", false, &[raw])).unwrap();
    assert_eq!(held(&store), 0);
    // An already applied old-key payload remains evidence after the key changes.
    let proof = fresh_key(&mut store, &private, 34);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"steady2",
            false,
            &[entity(
                &merge::client_tag_hash("phi-settings"),
                1,
                false,
                &ciphertext,
            )],
        ),
    )
    .unwrap();
    assert_eq!(held(&store), 0);
}

#[test]
fn build_retry_arm_and_page_recovery_failures_preserve_the_original_gate() {
    for failure in [
        Failure::SyncPage(0),
        Failure::SyncPage(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let plain = payload([("new-future-key", SettingValue::string("retained", 50))]);
        let ciphertext =
            phi_core::keys::seal_symmetric(&plain, &SymmetricKey::from_bytes(&[35; 32]).unwrap())
                .unwrap();
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"held",
                false,
                &[entity(
                    &merge::client_tag_hash("phi-settings"),
                    1,
                    false,
                    &ciphertext,
                )],
            ),
        )
        .unwrap();
        store
            .commit_lifecycle(|db| {
                db.execute(
                    "UPDATE unreadable_arrivals SET build_discriminator='phi-sync-landing-v1'",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        let proof = fresh_key(&mut store, &private, 35);
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(finish(&mut store, &h, &private, &page(b"recovered", false, &[])).is_err());
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(held(&store), i64::from(failure != Failure::Commit));
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn decoder_change_replay_is_atomic_and_an_unreadable_retry_does_not_loop() {
    for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"held", false, &[entity("future", 1, false, b"bad")]),
        )
        .unwrap();
        store
            .commit_lifecycle(|db| {
                db.execute(
                    "UPDATE unreadable_arrivals SET build_discriminator='phi-sync-landing-v1'",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        store
            .request_sync(store.token(), 0, phi_core::sync::schedule::Demand::User)
            .unwrap();
        let a = store
            .begin_sync_round(store.token(), domain(), &proof, &private, 0)
            .unwrap();
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store
                .finish_sync_inventory(
                    a,
                    InventoryResult::Observed(vec![NativeProfile {
                        id: LocalProfileId::new("Default".into()).unwrap(),
                        name: "Local".into(),
                        device_only: false
                    }])
                )
                .is_err()
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before);
        }
        let state = sync::read_state(&store.db).unwrap().unwrap();
        assert_eq!(state.replay_in_progress, failure == Failure::Commit);
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        let a = store.issue_sync_pull(store.token(), &h).unwrap();
        assert_eq!(
            a.body(),
            phi_core::wire::updates::request(b"", "birthday").unwrap()
        );
        store
            .finish_sync_pull(
                a,
                HttpResponse {
                    headers: &[],
                    received: ReceivedAt {
                        wall_ms: 2000,
                        monotonic_ms: 0,
                    },
                    status: 200,
                    body: &page(b"retried", false, &[]),
                },
                &private,
            )
            .unwrap();
        assert_eq!(held(&store), 1);
        assert_eq!(
            store
                .db
                .query_row("SELECT retry_count FROM unreadable_arrivals", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            1
        );
        let h = begin(&mut store, &private, &proof);
        let a = store.issue_sync_pull(store.token(), &h).unwrap();
        assert_eq!(
            a.body(),
            phi_core::wire::updates::request(b"retried", "birthday").unwrap()
        );
    }
}
