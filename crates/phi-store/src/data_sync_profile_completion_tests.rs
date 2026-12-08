use super::*;
use phi_core::wire::{EntityKind, PhiEntity, SettingValue, SpaceEntity};
use sync::profiles::claims::{Phase, completion};
#[path = "data_sync_profile_delete_history_tests.rs"]
mod deletion_history_tests;
#[path = "data_sync_profile_gone_tests.rs"]
mod gone_tests;
#[path = "data_sync_profile_replacement_tests.rs"]
mod replacement_tests;
#[path = "data_sync_profile_retention_tests.rs"]
mod retention_tests;

fn reserve_adopt(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> Handle {
    reserve_adopt_for(store, private, proof, "a", operation())
}
fn reserve_adopt_for(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    id: &str,
    operation: OperationId,
) -> Handle {
    let h = list(store, private, proof, &[id], 0);
    let a = read(store, &h, 0);
    let body = key(store, private, proof, id, Some(true));
    store
        .finish_profile_discovery_key(a, 200, &body, private, 0)
        .unwrap();
    let Work::Compare(a) = store.next_profile_discovery(store.token(), &h, 0).unwrap() else {
        panic!("compare")
    };
    let claim = store
        .finish_profile_discovery_names(a, &[false], inventory(), 0)
        .unwrap();
    let op = store.reserve_profile_claim(claim, operation, 0).unwrap();
    let a = store
        .issue_key_read(store.token(), op.key_operation, proof)
        .unwrap();
    let ark = store
        .open_authorized_ark(store.token(), proof, private)
        .unwrap();
    let envelope = profiles::seal(
        &SymmetricKey::from_bytes(&[72; 32]).unwrap(),
        "Envelope name",
        Some(true),
        &ark,
    )
    .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&envelope), private)
        .unwrap();
    h
}
fn issue(store: &mut Store<'_, '_>, h: &Handle, private: &DevicePrivateKey) -> completion::Attempt {
    let completion::Work::Observe(a) = store
        .issue_profile_claim_completion(store.token(), h, operation(), private, 0)
        .unwrap()
    else {
        panic!("observe")
    };
    a
}
fn created_rows() -> InventoryResult {
    let InventoryResult::Observed(mut rows) = inventory() else {
        panic!("inventory")
    };
    rows.push(NativeProfile {
        id: LocalProfileId::new("Profile 1".into()).unwrap(),
        name: "Entity a".into(),
        device_only: false,
    });
    InventoryResult::Observed(rows)
}
fn reserve_create(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> Handle {
    let h = native_tests::reserve(store, private, proof);
    native_tests::ready_key(store, private, proof);
    native_tests::names(store, &h, private);
    let a = store
        .issue_profile_claim_create(&h, operation(), private, 0)
        .unwrap();
    store
        .finish_profile_claim_create(
            a,
            sync::profiles::claims::native::Outcome::Created(
                LocalProfileId::new("Profile 1".into()).unwrap(),
            ),
        )
        .unwrap();
    h
}

#[test]
fn adoption_preserves_initial_pairing_history_and_reopens_with_exact_completion_receipt() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let h = reserve_adopt(&mut store, &private, &proof);
    let before = header(&store.db).unwrap();
    let state = store.sync_state(store.token()).unwrap();
    let a = issue(&mut store, &h, &private);
    let result = store
        .finish_profile_claim_completion(a, inventory(), &private, 0)
        .unwrap();
    assert_eq!(header(&store.db).unwrap(), (before.0 + 1, before.1 + 1));
    assert_eq!(metadata_tests::mapped(&store).0, "a");
    assert_eq!(store.sync_state(store.token()).unwrap(), state);
    assert_eq!(
        store
            .inspect_profile_claim(store.token(), operation())
            .unwrap()
            .unwrap()
            .phase,
        Phase::Completed
    );
    assert!(matches!(
        store.next_profile_discovery(store.token(), &h, 0).unwrap(),
        Work::Done
    ));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.receipt(store.token(), operation()).unwrap(),
        Some(result.clone())
    );
    assert!(
        matches!(store.issue_profile_claim_completion(store.token(),&h,operation(),&private,0).unwrap(),completion::Work::Completed(r) if r==result)
    );
    assert!(
        store
            .stop_profile_claim(store.token(), operation())
            .is_err()
    );
}

#[test]
fn an_account_profile_counts_as_unmapped_from_its_replay_until_its_claim_completes() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    // The device's own Profile is mapped, and the replay has brought no
    // other Profile of the account.
    assert!(!store.account_profile_unmapped(store.token()).unwrap());
    drain(&mut store, &private, &proof, &["a"]);
    assert!(store.account_profile_unmapped(store.token()).unwrap());
    // A claim that is reserved and whose Profile is made maps nothing yet.
    let h = reserve_create(&mut store, &private, &proof);
    assert!(store.account_profile_unmapped(store.token()).unwrap());
    let a = issue(&mut store, &h, &private);
    store
        .finish_profile_claim_completion(a, created_rows(), &private, 0)
        .unwrap();
    assert!(!store.account_profile_unmapped(store.token()).unwrap());
    // The read belongs to the mount that is ready.
    drop(store);
    let stale = Store::open(&mut control, &f.path).unwrap().token();
    let store = Store::open(&mut control, &f.path).unwrap();
    assert!(store.account_profile_unmapped(stale).is_err());
}

#[test]
fn native_creation_completes_in_original_pass_without_duplicate_effect_or_pairing_reset() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let h = reserve_create(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private);
    store
        .finish_profile_claim_completion(a, created_rows(), &private, 0)
        .unwrap();
    assert_eq!(metadata_tests::mapped(&store).0, "account-default");
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT global_uuid FROM profile_mappings WHERE local_id='Profile 1'",
                [],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        b"a"
    );
    assert!(
        store
            .profile_claim_creations(store.token())
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        store.next_profile_discovery(store.token(), &h, 0).unwrap(),
        Work::Done
    ));
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert!(store.receipt(store.token(), operation()).unwrap().is_some());
}

#[test]
fn completion_faults_leave_whole_reservation_or_whole_receipt_after_reopen() {
    for create in [false, true] {
        for failure in [
            Failure::SyncClaim(5),
            Failure::SyncClaim(6),
            Failure::SyncClaim(7),
            Failure::Receipt,
            Failure::Row,
            Failure::Sequence,
            Failure::Commit,
        ] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            drain(&mut store, &private, &proof, &["a"]);
            let h = if create {
                reserve_create(&mut store, &private, &proof)
            } else {
                reserve_adopt(&mut store, &private, &proof)
            };
            let a = issue(&mut store, &h, &private);
            let before = header(&store.db).unwrap();
            store.failure = Some(failure);
            let result = store.finish_profile_claim_completion(
                a,
                if create { created_rows() } else { inventory() },
                &private,
                0,
            );
            assert!(result.is_err(), "{create} {failure:?}");
            drop(store);
            let store = Store::open(&mut control, &f.path).unwrap();
            let committed = failure == Failure::Commit;
            assert_eq!(
                store.receipt(store.token(), operation()).unwrap().is_some(),
                committed
            );
            assert_eq!(
                store
                    .inspect_profile_claim(store.token(), operation())
                    .unwrap()
                    .unwrap()
                    .phase,
                if committed {
                    Phase::Completed
                } else {
                    Phase::Reserved
                }
            );
            assert_eq!(
                header(&store.db).unwrap(),
                if committed {
                    (before.0 + 1, before.1 + 1)
                } else {
                    before
                }
            );
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT count(*) FROM profile_mappings WHERE global_uuid=x'61'",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                i64::from(committed)
            );
            assert_eq!(
                store
                    .db
                    .query_row("SELECT count(*) FROM profiles", [], |r| r.get::<_, i64>(0))
                    .unwrap(),
                1 + i64::from(create && committed)
            );
        }
    }
}

#[test]
fn superseded_observation_cannot_consume_current_completion_permission() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let h = reserve_adopt(&mut store, &private, &proof);
    let stale = issue(&mut store, &h, &private);
    let current = issue(&mut store, &h, &private);
    assert_eq!(
        store.finish_profile_claim_completion(stale, inventory(), &private, u64::MAX),
        Err(Error::StaleSession)
    );
    store
        .finish_profile_claim_completion(current, inventory(), &private, 0)
        .unwrap();
}

#[test]
fn changed_inventory_rows_cursor_or_key_cannot_complete_original_claim() {
    for changed in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &["a"]);
        let h = reserve_adopt(&mut store, &private, &proof);
        let a = issue(&mut store, &h, &private);
        let mut observed = inventory();
        match changed {
            0 => { let InventoryResult::Observed(rows)= &mut observed else {unreachable!()}; rows[0].name="User renamed".into(); }
            1 => store.commit_lifecycle(|db| { db.execute("UPDATE profiles SET display_name='Local edit',revision=? WHERE local_id='Default'",[header(db)?.0+1])?; Ok(()) }).unwrap(),
            2 => store.commit_lifecycle(|db| { db.execute("UPDATE entity_cursors SET server_version=server_version+1 WHERE kind=6 AND identity=x'61'",[])?; Ok(()) }).unwrap(),
            _ => { let op=store.inspect_profile_claim(store.token(),operation()).unwrap().unwrap(); let a=store.issue_key_read(store.token(),op.key_operation,&proof).unwrap(); let ark=store.open_authorized_ark(store.token(),&proof,&private).unwrap(); let envelope=profiles::seal(&SymmetricKey::from_bytes(&[72;32]).unwrap(),"New name",Some(true),&ark).unwrap(); store.finish_key_read(a,key_effects::ReadResult::Envelope(&envelope),&private).unwrap(); }
        }
        assert!(
            store
                .finish_profile_claim_completion(a, observed, &private, 0)
                .is_err()
        );
        assert_eq!(metadata_tests::mapped(&store).0, "account-default");
        assert!(store.receipt(store.token(), operation()).unwrap().is_none());
    }
}

#[test]
fn completed_claims_retain_history_and_native_proof_through_cleanup() {
    for create in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &["a"]);
        let h = if create {
            reserve_create(&mut store, &private, &proof)
        } else {
            reserve_adopt(&mut store, &private, &proof)
        };
        let a = issue(&mut store, &h, &private);
        let result = store
            .finish_profile_claim_completion(
                a,
                if create { created_rows() } else { inventory() },
                &private,
                0,
            )
            .unwrap();
        let cleanup = OperationId::from_bytes([233; 16]);
        store
            .stage_sync_cleanup(
                store.token(),
                cleanup,
                OperationId::from_bytes([191; 16]),
                cleanup::Mode::Reconfigure,
            )
            .unwrap();
        cleanup_tests::quiesce(&mut store, cleanup);
        store
            .retire_local_sync_metadata(store.token(), cleanup)
            .unwrap();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.receipt(store.token(), operation()).unwrap(),
            Some(result.clone())
        );
        assert!(
            matches!(store.issue_profile_claim_completion(store.token(),&h,operation(),&private,0).unwrap(),completion::Work::Completed(r) if r==result)
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM profiles", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1 + i64::from(create)
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM host_effects WHERE kind=3", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap(),
            i64::from(create)
        );
    }
}

#[test]
fn completed_mapping_evidence_receipt_and_chain_corruption_refuse_mount() {
    for sql in [
        "UPDATE profile_mappings SET global_uuid=x'62' WHERE local_id='Default'",
        "UPDATE lifecycle_journals SET evidence=CAST(evidence||x'00' AS BLOB) WHERE kind=11",
        "DELETE FROM command_receipts WHERE operation_uuid IN(SELECT operation_uuid FROM lifecycle_journals WHERE kind=11)",
        "DELETE FROM lifecycle_journals WHERE kind=11",
        "UPDATE command_receipts SET committed_sequence=1 WHERE operation_uuid IN(SELECT operation_uuid FROM lifecycle_journals WHERE kind=11)",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &["a"]);
        let h = reserve_adopt(&mut store, &private, &proof);
        let a = issue(&mut store, &h, &private);
        store
            .finish_profile_claim_completion(a, inventory(), &private, 0)
            .unwrap();
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        store.db.execute(sql, []).unwrap();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
    }
}

#[test]
fn successive_default_replacements_need_an_unbroken_history_from_initial_pairing() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a", "b"]);
    let h = reserve_adopt(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private);
    store
        .finish_profile_claim_completion(a, inventory(), &private, 0)
        .unwrap();
    assert!(matches!(
        store.next_profile_discovery(store.token(), &h, 0).unwrap(),
        Work::Done
    ));
    let second = OperationId::from_bytes([210; 16]);
    let h = reserve_adopt_for(&mut store, &private, &proof, "b", second);
    let completion::Work::Observe(a) = store
        .issue_profile_claim_completion(store.token(), &h, second, &private, 0)
        .unwrap()
    else {
        panic!("observe")
    };
    store
        .finish_profile_claim_completion(a, inventory(), &private, 0)
        .unwrap();
    assert_eq!(metadata_tests::mapped(&store).0, "b");
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    store
        .db
        .execute(
            "DELETE FROM lifecycle_journals WHERE operation_uuid=?",
            [operation().as_bytes().as_slice()],
        )
        .unwrap();
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_err());
}

#[test]
fn remapping_detaches_old_profile_cursor_and_holds_original_space_owner() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let space = PhiEntity {
        kind: Some(EntityKind::Space(SpaceEntity {
            space_uuid: "old-space".into(),
            profile_uuid: Some(SettingValue::string("account-default", 10)),
            name: Some(SettingValue::string("Old space", 10)),
            rank: Some(SettingValue::string("V", 10)),
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"space",
            false,
            &[
                metadata_tests::arrival(1, &space),
                metadata_tests::arrival(
                    1,
                    &metadata_tests::profile("account-default", "Local", 10),
                ),
                metadata_tests::arrival(1, &metadata_tests::profile("a", "Entity a", 10)),
            ],
        ),
    )
    .unwrap();
    store.end_sync_round(store.token(), &h, 0).unwrap();
    let h = reserve_adopt(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private);
    store
        .finish_profile_claim_completion(a, inventory(), &private, 0)
        .unwrap();
    let old: Option<String> = store
        .db
        .query_row(
            "SELECT local_claim FROM entity_cursors WHERE kind=6 AND identity=?",
            [b"account-default".as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    assert!(old.is_none());
    let held:(Vec<u8>,String,String)=store.db.query_row("SELECT c.held_global_profile,c.held_local_profile,s.profile_id FROM entity_cursors c JOIN spaces s ON s.local_id=c.local_claim WHERE c.kind=2 AND c.identity=?",[b"old-space".as_slice()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    assert_eq!(
        held,
        (
            b"account-default".to_vec(),
            "Default".into(),
            "Default".into()
        )
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pending_created_identity_completes_after_reopen_only_with_fresh_receipt_and_key() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    reserve_create(&mut store, &private, &proof);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let a = store
        .begin_profile_discovery(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    let h = a.handle().clone();
    let lookup = store
        .lookup_profile_claim_create(store.token(), operation())
        .unwrap();
    store
        .finish_profile_claim_create(
            lookup,
            sync::profiles::claims::native::Outcome::Created(
                LocalProfileId::new("Profile 1".into()).unwrap(),
            ),
        )
        .unwrap();
    let a = store
        .finish_profile_discovery_inventory(a, created_rows(), 0)
        .unwrap();
    store
        .finish_profile_discovery_list(
            a,
            200,
            br#"[{"profile_uuid":"account-default"},{"profile_uuid":"a"}]"#,
            0,
        )
        .unwrap();
    let a = read(&mut store, &h, 0);
    let body = key(&store, &private, &proof, "a", Some(false));
    store
        .finish_profile_discovery_key(a, 200, &body, &private, 0)
        .unwrap();
    let Work::Compare(a) = store.next_profile_discovery(store.token(), &h, 0).unwrap() else {
        panic!("compare")
    };
    let claim = store
        .finish_profile_discovery_names(a, &[false, false], created_rows(), 0)
        .unwrap();
    assert!(matches!(claim.target(), Target::ReuseCreated(_)));
    store.reserve_profile_claim(claim, operation(), 0).unwrap();
    native_tests::ready_key(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private);
    store
        .finish_profile_claim_completion(a, created_rows(), &private, 0)
        .unwrap();
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM host_effects WHERE kind=3 AND attempt_count=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
}

#[test]
fn unresolved_native_rename_blocks_replacing_its_local_mapping() {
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
        &page(
            b"name",
            false,
            &[
                metadata_tests::arrival(
                    1,
                    &metadata_tests::profile("account-default", "New name", 10),
                ),
                metadata_tests::arrival(1, &metadata_tests::profile("a", "Entity a", 10)),
            ],
        ),
    )
    .unwrap();
    let rename = OperationId::from_bytes([171; 16]);
    store
        .prepare_sync_profile_name(
            store.token(),
            &h,
            rename,
            phi_core::ids::ProfileUuid::new("account-default".into()).unwrap(),
        )
        .unwrap();
    let pending = store
        .issue_sync_profile_name(store.token(), &h, rename)
        .unwrap();
    store.end_sync_round(store.token(), &h, 0).unwrap();
    let h = reserve_adopt(&mut store, &private, &proof);
    assert!(
        store
            .issue_profile_claim_completion(store.token(), &h, operation(), &private, 0)
            .is_err()
    );
    assert_eq!(metadata_tests::mapped(&store).0, "account-default");
    assert!(
        store
            .finish_sync_profile_name(pending, sync::metadata::names::Outcome::Refused)
            .is_err()
    );
    let pending = store
        .lookup_sync_profile_name(store.token(), rename)
        .unwrap();
    store
        .finish_sync_profile_name(pending, sync::metadata::names::Outcome::Refused)
        .unwrap();
    let h = reserve_adopt(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private);
    store
        .finish_profile_claim_completion(a, inventory(), &private, 0)
        .unwrap();
}

#[test]
fn proved_creation_suffix_reconciles_base_name_without_publishing_a_native_collision_suffix() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let h = native_tests::reserve(&mut store, &private, &proof);
    native_tests::ready_key(&mut store, &private, &proof);
    let a = store
        .issue_profile_claim_names(&h, operation(), "Profile", &private, 0)
        .unwrap();
    let mut unavailable = vec![false; a.candidates().len()];
    unavailable[0] = true;
    let InventoryResult::Observed(native) = inventory() else {
        unreachable!()
    };
    let effect = store
        .finish_profile_claim_names(
            a,
            pairing::native_profiles::Names {
                native,
                unavailable,
            },
            &private,
            0,
        )
        .unwrap();
    assert_ne!(effect.name.as_deref(), Some("Entity a"));
    let a = store
        .issue_profile_claim_create(&h, operation(), &private, 0)
        .unwrap();
    store
        .finish_profile_claim_create(
            a,
            sync::profiles::claims::native::Outcome::Created(
                LocalProfileId::new("Profile 1".into()).unwrap(),
            ),
        )
        .unwrap();
    let mut rows = created_rows();
    let InventoryResult::Observed(observed) = &mut rows else {
        unreachable!()
    };
    observed[1].name = effect.name.unwrap();
    let a = issue(&mut store, &h, &private);
    store
        .finish_profile_claim_completion(a, rows, &private, 0)
        .unwrap();
    let row:(Option<Vec<u8>>,Option<Vec<u8>>,Vec<u8>)=store.db.query_row("SELECT pending_inbound,pending_outbound,reconciled_payload FROM entity_cursors WHERE kind=6 AND identity=x'61'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    assert_eq!((row.0, row.1), (None, None));
    let Some(EntityKind::Profile(profile)) = PhiEntity::decode(&row.2).unwrap().kind else {
        panic!("profile")
    };
    assert_eq!(phi_core::wire::value(&profile.name).str(), "Entity a");
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
