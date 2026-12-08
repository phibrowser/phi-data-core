use super::*;

fn native(name: &str) -> InventoryResult {
    InventoryResult::Observed(vec![NativeProfile {
        id: LocalProfileId::new("Default".into()).unwrap(),
        name: name.into(),
        device_only: false,
    }])
}
fn observe(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
) -> sync::metadata::initial_profiles::Attempt {
    match store
        .prepare_sync_next(
            store.token(),
            h,
            OperationId::from_bytes([180; 16]),
            private,
        )
        .unwrap()
    {
        Preparation::ObserveProfiles(a) => a,
        other => panic!("expected inventory: {other:?}"),
    }
}
fn fresh_round(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> sync::Handle {
    let h = begin(store, private, proof);
    finish(store, &h, private, &page(b"initial-profile", false, &[])).unwrap();
    settle_initial_settings(store, &h, private);
    h
}
#[test]
fn initial_profile_uses_native_fallback_zero_stamp_and_only_receipt_establishes_baseline() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    store
        .db
        .execute(
            "UPDATE profiles SET display_name=NULL,created_at=NULL WHERE local_id='Default'",
            [],
        )
        .unwrap();
    let h = fresh_round(&mut store, &private, &proof);
    let before = header(&store.db).unwrap();
    let a = observe(&mut store, &h, &private);
    assert_eq!(header(&store.db).unwrap(), before);
    store
        .finish_sync_profile_inventory(a, native("Localized Phi"))
        .unwrap();
    assert_eq!(header(&store.db).unwrap(), before);
    let p = prepared(&mut store, &h, &private, 180);
    let j = retained(&store, 180);
    assert_eq!(j.artifact.record().entries.len(), 1);
    let snapshot = &j.artifact.record().entries[0].snapshot;
    assert_eq!(snapshot.key.kind, Kind::Profile);
    assert_eq!(snapshot.base_server_id, None);
    assert_eq!(snapshot.base_server_version, 0);
    let bytes = snapshot.projection.clone().unwrap();
    let Some(EntityKind::Profile(value)) = PhiEntity::decode(&bytes).unwrap().kind else {
        panic!("profile")
    };
    assert_eq!(value.name, Some(SettingValue::string("Localized Phi", 0)));
    assert_eq!(value.created_at_ms, 0);
    assert_eq!(
        current(&store, Kind::Profile, &value.profile_uuid),
        (None, 0, None, None, Some(bytes.clone()))
    );
    let attempt = store.issue_sync_commit(store.token(), p, &private).unwrap();
    assert_eq!(
        complete(&mut store, attempt, &[(1, "new-profile".into(), 1)]),
        publish::Progress::Accepted
    );
    let c = current(&store, Kind::Profile, &value.profile_uuid);
    assert_eq!(c.2, Some(bytes.clone()));
    assert_eq!(c.3, Some(bytes));
    assert_eq!(c.4, None);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT baseline_local_name FROM entity_cursors WHERE kind=6",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "Localized Phi"
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT display_name FROM profiles WHERE local_id='Default'",
                [],
                |r| r.get::<_, Option<String>>(0)
            )
            .unwrap(),
        None
    );
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}

#[test]
fn initial_profile_seed_rolls_back_or_recovers_without_fabricated_server_identity() {
    for failure in [
        Failure::SyncProfileSeed,
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = fresh_round(&mut store, &private, &proof);
        let a = observe(&mut store, &h, &private);
        store
            .finish_sync_profile_inventory(a, native("Local"))
            .unwrap();
        store.failure = Some(failure);
        assert!(
            store
                .prepare_sync_next(
                    store.token(),
                    &h,
                    OperationId::from_bytes([180; 16]),
                    &private
                )
                .is_err()
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let c = store
            .db
            .query_row(
                "SELECT count(*) FROM entity_cursors WHERE kind=6",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap();
        assert_eq!(c, i64::from(failure == Failure::Commit));
        if c > 0 {
            let id = mapped(&store).0;
            let c = current(&store, Kind::Profile, &id);
            assert_eq!((c.0, c.1, c.2, c.3), (None, 0, None, None));
            assert!(c.4.is_some());
        }
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM prepared_batches WHERE NOT EXISTS(SELECT 1 FROM prepared_commits c WHERE c.batch_uuid=prepared_batches.batch_uuid AND c.kind=1 AND prepared_batches.status=2)", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}

#[test]
fn initial_profile_inventory_rejects_old_rounds_incomplete_lists_and_changed_rows() {
    for changed in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = fresh_round(&mut store, &private, &proof);
        let old = observe(&mut store, &h, &private);
        let current = observe(&mut store, &h, &private);
        assert!(matches!(
            store.finish_sync_profile_inventory(old, native("Local")),
            Err(Error::StaleSession)
        ));
        if changed {
            store
                .db
                .execute(
                    "UPDATE profiles SET revision=revision+1 WHERE local_id='Default'",
                    [],
                )
                .unwrap();
        }
        assert!(
            store
                .finish_sync_profile_inventory(
                    current,
                    if changed {
                        native("Local")
                    } else {
                        InventoryResult::Observed(vec![])
                    }
                )
                .is_err()
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM entity_cursors WHERE kind=6",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
    }
}

#[test]
fn initial_profile_batches_share_one_fresh_inventory_and_publish_in_identity_order() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let InventoryResult::Observed(mut natives) = native("Local") else {
        panic!("native")
    };
    for i in 0..30 {
        let id = format!("P{i:02}");
        let remote = format!("profile-{i:02}");
        store.db.execute("INSERT INTO profiles(local_id,guid,display_name,created_at,availability,revision,scope) VALUES(?,?,?,NULL,0,0,0)",params![id,format!("guid-{i}"),id]).unwrap();
        store.db.execute("INSERT INTO profile_mappings(local_id,global_uuid,mapping_revision,provenance) VALUES(?,?,0,0)",params![id,remote.as_bytes()]).unwrap();
        natives.push(NativeProfile {
            id: LocalProfileId::new(id.clone()).unwrap(),
            name: id,
            device_only: false,
        });
    }
    let a = store
        .begin_sync_round(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    let h = a.handle().clone();
    store
        .finish_sync_inventory(a, InventoryResult::Observed(natives.clone()))
        .unwrap();
    finish(&mut store, &h, &private, &page(b"all-profiles", false, &[])).unwrap();
    settle_initial_settings(&mut store, &h, &private);
    let mut count = 0;
    let mut batches = 0;
    let mut observations = 0;
    let mut identities = Vec::new();
    for _ in 0..10 {
        match store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([180 + batches; 16]),
                &private,
            )
            .unwrap()
        {
            Preparation::ObserveProfiles(a) => {
                observations += 1;
                store
                    .finish_sync_profile_inventory(a, InventoryResult::Observed(natives.clone()))
                    .unwrap();
            }
            Preparation::Ready(p) => {
                let j = retained(&store, 180 + batches);
                let entries = &j.artifact.record().entries;
                assert!(entries.len() <= 25);
                assert!(entries.iter().all(|e| e.snapshot.key.kind == Kind::Profile));
                identities.extend(entries.iter().map(|e| e.snapshot.key.identity.clone()));
                let replies: Vec<_> = (0..entries.len())
                    .map(|i| (1, format!("profile-server-{}", count + i), 1))
                    .collect();
                count += entries.len();
                batches += 1;
                let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
                complete(&mut store, a, &replies);
            }
            Preparation::Blocked(publish::Block::MetadataPending) => {
                store.materialize_sync_spaces(store.token(), &h, 0).unwrap();
            }
            Preparation::NoChange => break,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!((count, batches, observations), (31, 2, 1));
    assert!(identities.windows(2).all(|p| p[0] < p[1]));
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}

#[test]
fn initial_unknown_create_blocks_mapping_replacement_until_exact_request_is_settled() {
    use sync::profiles::register::{CompletionWork, Work};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = fresh_round(&mut store, &private, &proof);
    let a = observe(&mut store, &h, &private);
    store
        .finish_sync_profile_inventory(a, native("Local"))
        .unwrap();
    let p = prepared(&mut store, &h, &private, 180);
    let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
    let request = a.body().to_vec();
    store
        .finish_sync_commit(
            a,
            HttpResponse {
                headers: &[],
                received: ReceivedAt {
                    wall_ms: 0,
                    monotonic_ms: 0,
                },
                status: 503,
                body: b"",
            },
        )
        .unwrap();
    store.end_sync_round(store.token(), &h, 0).unwrap();
    let old = mapped(&store).0;
    let op_id = OperationId::from_bytes([171; 16]);
    let a = store
        .begin_profile_registration_review(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    let r = a.handle().clone();
    let a = store
        .finish_profile_registration_inventory(a, native("Local"), 0)
        .unwrap();
    store
        .finish_profile_registration_list(a, 200, b"[]", 0)
        .unwrap();
    let Work::Read(a) = store
        .next_profile_registration_review(store.token(), &r, 0)
        .unwrap()
    else {
        panic!("read")
    };
    store
        .finish_profile_registration_key(a, 404, b"", &private, 0)
        .unwrap();
    let Work::Eligible(s) = store
        .next_profile_registration_review(store.token(), &r, 0)
        .unwrap()
    else {
        panic!("eligible")
    };
    let op = store
        .reserve_profile_registration(s, op_id, &private, 0)
        .unwrap();
    let a = store
        .issue_key_read(store.token(), op.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Missing, &private)
        .unwrap();
    let a = store
        .issue_key_write(store.token(), op.key_operation, &proof)
        .unwrap();
    let envelope = a.envelope().to_vec();
    store
        .finish_key_write(a, key_effects::WriteResult::Applied)
        .unwrap();
    let a = store
        .issue_key_read(store.token(), op.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&envelope), &private)
        .unwrap();
    let CompletionWork::Observe(a) = store
        .issue_profile_registration_completion(store.token(), &r, op_id, &private, 0)
        .unwrap()
    else {
        panic!("observe")
    };
    assert_eq!(
        store.finish_profile_registration_completion(a, native("Local"), &private, 0),
        Err(Error::RecoveryRequired)
    );
    assert_eq!(mapped(&store).0, old);
    assert!(store.receipt(store.token(), op_id).unwrap().is_none());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    store.sync_wake(store.token(), 5_000).unwrap();
    let h = fresh_round(&mut store, &private, &proof);
    let p = prepared(&mut store, &h, &private, 181);
    let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
    assert_eq!(a.body(), request);
    complete(&mut store, a, &[(1, "settled-old-profile".into(), 1)]);
    store.end_sync_round(store.token(), &h, 5_000).unwrap();
    let a = store
        .begin_profile_registration_review(store.token(), domain(), &proof, &private, 5_000)
        .unwrap();
    let r = a.handle().clone();
    let a = store
        .finish_profile_registration_inventory(a, native("Local"), 5_000)
        .unwrap();
    store
        .finish_profile_registration_list(a, 200, b"[]", 5_000)
        .unwrap();
    let Work::Read(a) = store
        .next_profile_registration_review(store.token(), &r, 5_000)
        .unwrap()
    else {
        panic!("read")
    };
    store
        .finish_profile_registration_key(a, 404, b"", &private, 5_000)
        .unwrap();
    let Work::Eligible(s) = store
        .next_profile_registration_review(store.token(), &r, 5_000)
        .unwrap()
    else {
        panic!("eligible")
    };
    store
        .reserve_profile_registration(s, op_id, &private, 5_000)
        .unwrap();
    let a = store
        .issue_key_read(store.token(), op.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&envelope), &private)
        .unwrap();
    let CompletionWork::Observe(a) = store
        .issue_profile_registration_completion(store.token(), &r, op_id, &private, 5_000)
        .unwrap()
    else {
        panic!("observe")
    };
    store
        .finish_profile_registration_completion(a, native("Local"), &private, 5_000)
        .unwrap();
    assert_eq!(mapped(&store).0, op.profile.as_str());
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}

#[test]
fn initial_profile_pull_preserves_native_fallback_without_inventing_a_rename() {
    for remote_name in ["Native fallback", "Remote rename"] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        store
            .db
            .execute(
                "UPDATE profiles SET display_name=NULL WHERE local_id='Default'",
                [],
            )
            .unwrap();
        let h = fresh_round(&mut store, &private, &proof);
        let a = observe(&mut store, &h, &private);
        store
            .finish_sync_profile_inventory(a, native("Native fallback"))
            .unwrap();
        let _unsent = prepared(&mut store, &h, &private, 180);
        let id = mapped(&store).0;
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        let remote = profile(&id, remote_name, 10);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"remote-first", false, &[arrival(1, &remote)]),
        )
        .unwrap();
        let pending = store.pending_sync_metadata(store.token(), None).unwrap();
        assert_eq!(pending.len(), usize::from(remote_name != "Native fallback"));
        let c = current(&store, Kind::Profile, &id);
        assert_eq!(c.2, Some(remote.clone()));
        if remote_name == "Native fallback" {
            assert_eq!(c.3, Some(remote));
            assert_eq!(c.4, None);
        } else {
            assert_eq!(c.3, None);
            assert_eq!(pending[0].projection, remote);
        }
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT baseline_local_name FROM entity_cursors WHERE kind=6",
                    [],
                    |r| r.get::<_, String>(0)
                )
                .unwrap(),
            "Native fallback"
        );
        drop(store);
        drop(Store::open(&mut control, &f.path).unwrap());
    }
}

#[test]
fn initial_profile_cursor_cannot_restore_a_fabricated_baseline_or_changed_binding() {
    for sql in [
        "UPDATE entity_cursors SET server_id='fabricated',server_version=1 WHERE kind=6",
        "UPDATE entity_cursors SET baseline_local_name='fabricated' WHERE kind=6",
        "UPDATE profiles SET display_name='different override' WHERE local_id='Default'",
        "UPDATE entity_cursors SET local_claim=NULL WHERE kind=6",
        "UPDATE entity_cursors SET pending_outbound=NULL WHERE kind=6",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = fresh_round(&mut store, &private, &proof);
        let a = observe(&mut store, &h, &private);
        store
            .finish_sync_profile_inventory(a, native("Local"))
            .unwrap();
        let _unsent = prepared(&mut store, &h, &private, 180);
        store.db.execute(sql, []).unwrap();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
    }
}

#[test]
fn mapping_pause_recovers_only_the_retained_unknown_request_and_never_publishes_new_intent() {
    use sync::profiles::register::Work;
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = fresh_round(&mut store, &private, &proof);
    let a = observe(&mut store, &h, &private);
    store
        .finish_sync_profile_inventory(a, native("Local"))
        .unwrap();
    let p = prepared(&mut store, &h, &private, 180);
    let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
    let exact = a.body().to_vec();
    store
        .finish_sync_commit(
            a,
            HttpResponse {
                status: 503,
                body: b"",
                headers: &[],
                received: ReceivedAt {
                    wall_ms: 0,
                    monotonic_ms: 0,
                },
            },
        )
        .unwrap();
    store.end_sync_round(store.token(), &h, 0).unwrap();
    let request = Request {
        operation: OperationId::from_bytes([170; 16]),
        store: store.token.store,
        expected_revision: None,
        command: Command::EditSetting {
            key: phi_core::settings::Key::SelectionTint,
            value: Scalar::Bool(true),
        },
    };
    store.execute_at(store.token(), &request, date()).unwrap();
    let a = store
        .begin_profile_registration_review(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    let review = a.handle().clone();
    let a = store
        .finish_profile_registration_inventory(a, native("Local"), 0)
        .unwrap();
    store
        .finish_profile_registration_list(a, 200, b"[]", 0)
        .unwrap();
    let Work::Read(a) = store
        .next_profile_registration_review(store.token(), &review, 0)
        .unwrap()
    else {
        panic!("read")
    };
    store
        .finish_profile_registration_key(a, 404, b"", &private, 0)
        .unwrap();
    store
        .cancel_profile_discovery(store.token(), &review)
        .unwrap();
    assert!(store.profile_mapping_pause(store.token()).unwrap().paused());
    store.sync_wake(store.token(), 5_000).unwrap();
    let h = fresh_round(&mut store, &private, &proof);
    let before = header(&store.db).unwrap();
    assert!(matches!(
        store
            .prepare_sync_settings(
                store.token(),
                &h,
                OperationId::from_bytes([181; 16]),
                &private
            )
            .unwrap(),
        Preparation::NoChange
    ));
    assert_eq!(header(&store.db).unwrap(), before);
    let p = prepared(&mut store, &h, &private, 181);
    let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
    assert_eq!(a.body(), exact);
    complete(&mut store, a, &[(1, "old-request-settled".into(), 1)]);
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([182; 16]),
                &private
            )
            .unwrap(),
        Preparation::Blocked(publish::Block::MappingPaused)
    ));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM prepared_commits WHERE kind=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1 // The initial seed was settled before mapping pause; no new Settings write.
    );
    store.end_sync_round(store.token(), &h, 5_000).unwrap();
    assert!(matches!(
        store.begin_sync_round(store.token(), domain(), &proof, &private, 5_000),
        Err(Error::SyncGate(round::Gate::MappingPaused))
    ));
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}

/// Open point 21: a mapped Profile whose initial seed is written and not yet
/// accepted leaves the device (`availability=2`). Old rule: the seed's cursor
/// was valid only for an available Profile, so the store refused the absent
/// state as invalid data. New rule: the seed stays valid and frozen, and
/// listed again it is the same seed. (A Profile's publication needs it
/// available, unchanged; the replica witnesses show that nothing is
/// published.)
#[test]
fn initial_profile_seed_stays_valid_and_unpublished_while_its_profile_is_absent() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = fresh_round(&mut store, &private, &proof);
    let a = observe(&mut store, &h, &private);
    store
        .finish_sync_profile_inventory(a, native("Localized Phi"))
        .unwrap();
    let _ = prepared(&mut store, &h, &private, 180);
    let (identity, seed): (Vec<u8>, Vec<u8>) = store
        .db
        .query_row(
            "SELECT identity,pending_outbound FROM entity_cursors WHERE kind=6 AND server_id IS NULL",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    for availability in [2, 0] {
        store
            .commit_lifecycle_checked(
                |db| {
                    db.execute(
                        "UPDATE profiles SET availability=? WHERE local_id='Default'",
                        [availability],
                    )?;
                    Ok(())
                },
                |db| {
                    validate_local_subset(db)?;
                    Ok(())
                },
            )
            .unwrap();
        let outbound: Vec<u8> = store
            .db
            .query_row(
                "SELECT pending_outbound FROM entity_cursors WHERE kind=6 AND identity=?",
                [&identity],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(outbound, seed, "the seed is kept as it was");
    }
}
