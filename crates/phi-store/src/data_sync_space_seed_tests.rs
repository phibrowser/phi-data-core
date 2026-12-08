use super::*;
use phi_core::{
    commands::{CreateSpace, EditSpace},
    ids::generate_runtime_space_uuid,
};

fn create(store: &mut Store<'_, '_>, op: u8) -> LocalSpaceId {
    let outcome = store
        .execute_at(
            store.token(),
            &Request {
                operation: OperationId::from_bytes([op; 16]),
                store: store.token().store,
                expected_revision: None,
                command: Command::CreateSpace(CreateSpace {
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    name: format!("Local {op}"),
                    color_hex: "#123".into(),
                    icon_name: "work".into(),
                    root_title: "Bookmarks".into(),
                    after: None,
                }),
            },
            date(),
        )
        .unwrap();
    let Outcome::SpaceCreated { id, .. } = outcome else {
        panic!()
    };
    id
}
fn round(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> sync::Handle {
    let h = begin(store, private, proof);
    let initial = store
        .db
        .query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=6)",
            [],
            |r| r.get::<_, bool>(0),
        )
        .unwrap();
    let entries = if initial {
        vec![arrival(1, &profile("account-default", "", 20))]
    } else {
        vec![]
    };
    finish(
        store,
        &h,
        private,
        &page(b"initial-spaces", false, &entries),
    )
    .unwrap();
    settle_initial_settings(store, &h, private);
    h
}
fn global(store: &Store<'_, '_>, id: &LocalSpaceId) -> String {
    String::from_utf8(
        store
            .db
            .query_row(
                "SELECT global_uuid FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=?",
                [id.as_str()],
                |r| r.get(0),
            )
            .unwrap(),
    )
    .unwrap()
}
fn count(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM entity_cursors WHERE kind=2",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
#[test]
fn initial_space_allocates_mapping_and_seed_without_server_baseline_then_accepts_exact_ack() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = create(&mut store, 91);
    assert_eq!(count(&store), 0);
    let h = round(&mut store, &private, &proof);
    let p = prepared(&mut store, &h, &private, 180);
    let identity = global(&store, &id);
    let epoch = store
        .sync_state(store.token())
        .unwrap()
        .unwrap()
        .enrollment_epoch as u64;
    assert_eq!(
        identity,
        generate_runtime_space_uuid(store.token().store, epoch, &id).as_str()
    );
    let j = retained(&store, 180);
    let entry = &j.artifact.record().entries[0].snapshot;
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(entry.key.kind, Kind::Space);
    assert_eq!(entry.local_claim.as_deref(), Some(id.as_str()));
    assert_eq!(entry.base_server_id, None);
    assert_eq!(entry.base_server_version, 0);
    let bytes = entry.projection.clone().unwrap();
    let Some(EntityKind::Space(s)) = PhiEntity::decode(&bytes).unwrap().kind else {
        panic!()
    };
    assert_eq!(s.name, Some(SettingValue::string("Local 91", 1123)));
    assert_eq!(
        s.profile_uuid,
        Some(SettingValue::string("account-default", 1123))
    );
    assert_eq!(s.rank, Some(SettingValue::string("V", 0)));
    assert_eq!(s.created_at_ms, 1123);
    assert_eq!(
        current(&store, Kind::Space, &identity),
        (None, 0, None, None, Some(bytes.clone()))
    );
    let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
    complete(&mut store, a, &[(1, "first-space".into(), 1)]);
    assert_eq!(
        current(&store, Kind::Space, &identity),
        (
            Some("first-space".into()),
            1,
            Some(bytes.clone()),
            Some(bytes),
            None
        )
    );
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}
#[test]
fn initial_space_unknown_create_keeps_exact_request_and_later_local_edit() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = create(&mut store, 91);
    let h = round(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 180);
    let exact = a.body().to_vec();
    store
        .execute_at(
            store.token(),
            &Request {
                operation: OperationId::from_bytes([92; 16]),
                store: store.token().store,
                expected_revision: None,
                command: Command::EditSpace(EditSpace {
                    id: id.clone(),
                    name: Some("Later local".into()),
                    color_hex: None,
                    icon_name: None,
                }),
            },
            date(),
        )
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = round(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 181);
    assert_eq!(a.body(), exact);
    complete(&mut store, a, &[(1, "first-space".into(), 1)]);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT name FROM spaces WHERE local_id=?",
                [id.as_str()],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "Later local"
    );
    let h = round(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 182);
    let j = retained(&store, 182);
    let Some(EntityKind::Space(s)) = PhiEntity::decode(
        j.artifact.record().entries[0]
            .snapshot
            .projection
            .as_ref()
            .unwrap(),
    )
    .unwrap()
    .kind
    else {
        panic!()
    };
    assert_eq!(wire::value(&s.name).str(), "Later local");
    assert!(wire::value(&s.name).updated_at_ms > 1123);
    complete(&mut store, a, &[(1, "first-space".into(), 2)]);
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}
#[test]
fn initial_space_sweep_drains_25_rows_before_account_key_publication_without_skips() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    for op in 90..120 {
        create(&mut store, op);
    }
    let h = round(&mut store, &private, &proof);
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([180; 16]),
                &private
            )
            .unwrap(),
        Preparation::Blocked(publish::Block::MetadataPending)
    ));
    assert_eq!(count(&store), 25);
    let a = issue(&mut store, &h, &private, 180);
    assert_eq!(count(&store), 30);
    let j = retained(&store, 180);
    assert_eq!(j.artifact.record().entries.len(), 25);
    let mut keys: std::collections::BTreeSet<_> = j
        .artifact
        .record()
        .entries
        .iter()
        .map(|e| e.snapshot.key.identity.clone())
        .collect();
    complete(&mut store, a, &results(&j, 1, 1));
    let a = issue(&mut store, &h, &private, 181);
    let j = retained(&store, 181);
    assert_eq!(j.artifact.record().entries.len(), 5);
    for e in &j.artifact.record().entries {
        assert!(keys.insert(e.snapshot.key.identity.clone()));
    }
    let replies: Vec<_> = (0..5).map(|i| (1, format!("second-{i}"), 1)).collect();
    complete(&mut store, a, &replies);
    assert_eq!(keys.len(), 30);
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([182; 16]),
                &private
            )
            .unwrap(),
        Preparation::NoChange
    ));
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}
#[test]
fn initial_space_mapping_seed_cursor_faults_roll_back_or_recover_together() {
    for failure in [
        Failure::SyncSpaceSeed(0),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let id = create(&mut store, 91);
        let h = round(&mut store, &private, &proof);
        let before = f.scan();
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
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(count(&store), i64::from(failure == Failure::Commit));
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before)
        }
        let proof = fresh(&mut store, &private);
        let h = round(&mut store, &private, &proof);
        let a = issue(&mut store, &h, &private, 180);
        assert_eq!(count(&store), 1);
        assert!(!global(&store, &id).is_empty());
        complete(&mut store, a, &[(1, "first-space".into(), 1)]);
        drop(store);
        drop(Store::open(&mut control, &f.path).unwrap());
    }
}

#[test]
fn initial_space_refuses_unattributed_rows_and_excludes_private_agent_rows() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    create(&mut store, 91);
    store
        .commit_lifecycle(|db| {
            for (id, name, color, icon) in [
                ("legacy", "Old", "", ""),
                ("incognito-space", "Private", "", ""),
                ("space.incognito.extra", "Private", "", ""),
                ("agent", "Agent", "#5856D6", "emoji:1F916"),
            ] {
                db.execute(
                    "INSERT INTO spaces VALUES(?,'Default',?,?,?,10,10,?,?,0,?)",
                    params![
                        id,
                        name,
                        color,
                        icon,
                        TimestampValue(date()),
                        TimestampValue(date()),
                        header(db)?.0 + 1
                    ],
                )?;
            }
            Ok(())
        })
        .unwrap();
    let h = round(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 180);
    assert_eq!(count(&store), 1);
    complete(&mut store, a, &[(1, "first-space".into(), 1)]);
    // An unattributed row has no local state that a round could supply: the
    // block is named as such since M6-4a (ABI 1.57; it was
    // `BaselineUnavailable` before).
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([181; 16]),
                &private
            )
            .unwrap(),
        Preparation::Blocked(publish::Block::LocalStateMissing)
    ));
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM space_mappings", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}
#[test]
fn initial_space_sql_abort_and_corrupt_origin_or_seed_never_mount_as_valid() {
    for table in ["space_mappings", "space_local_state", "entity_cursors"] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        create(&mut store, 91);
        let h = round(&mut store, &private, &proof);
        let before = f.scan();
        store.db.execute_batch(&format!("CREATE TEMP TRIGGER refuse_initial BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT,'first publication fault'); END")).unwrap();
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
        assert_eq!(f.scan(), before);
        drop(store);
        drop(Store::open(&mut control, &f.path).unwrap());
    }
    for damage in [
        "UPDATE space_mappings SET provenance=2",
        "UPDATE space_local_state SET projection_seed=NULL",
        "UPDATE space_mappings SET global_uuid=CAST('wrong' AS BLOB)",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        create(&mut store, 91);
        let h = round(&mut store, &private, &proof);
        prepared(&mut store, &h, &private, 180);
        store.db.execute_batch(damage).unwrap();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err());
    }
}
#[test]
fn initial_space_cleanup_keeps_local_seed_and_receipt_but_retires_account_identity() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = create(&mut store, 91);
    let h = round(&mut store, &private, &proof);
    prepared(&mut store, &h, &private, 180);
    let before: Vec<u8> = store
        .db
        .query_row(
            "SELECT projection_seed FROM space_local_state WHERE local_id=?",
            [id.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    let op = OperationId::from_bytes([233; 16]);
    store
        .stage_sync_cleanup(
            store.token(),
            op,
            OperationId::from_bytes([191; 16]),
            cleanup::Mode::Reconfigure,
        )
        .unwrap();
    cleanup_tests::quiesce(&mut store, op);
    store.retire_local_sync_metadata(store.token(), op).unwrap();
    assert_eq!(count(&store), 0);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM space_mappings", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT projection_seed FROM space_local_state WHERE local_id=?",
                [id.as_str()],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        before
    );
    assert!(
        read_receipt(&store.db, OperationId::from_bytes([91; 16]))
            .unwrap()
            .is_some()
    );
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}

#[test]
fn initial_space_waits_for_profile_receipt_and_keeps_command_time_rank() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let first = create(&mut store, 91);
    let second = create(&mut store, 92);
    store
        .execute_at(
            store.token(),
            &Request {
                store: store.token().store,
                operation: OperationId::from_bytes([93; 16]),
                expected_revision: None,
                command: Command::ReorderSpaces(vec![second.clone(), first.clone()]),
            },
            date(),
        )
        .unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"empty", false, &[])).unwrap();
    settle_initial_settings(&mut store, &h, &private);
    let Preparation::ObserveProfiles(attempt) = store
        .prepare_sync_next(
            store.token(),
            &h,
            OperationId::from_bytes([180; 16]),
            &private,
        )
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_sync_profile_inventory(
            attempt,
            InventoryResult::Observed(vec![NativeProfile {
                id: LocalProfileId::new("Default".into()).unwrap(),
                name: "Local".into(),
                device_only: false,
            }]),
        )
        .unwrap();
    let a = issue(&mut store, &h, &private, 180);
    let j = retained(&store, 180);
    assert!(
        j.artifact
            .record()
            .entries
            .iter()
            .all(|e| e.snapshot.key.kind == Kind::Profile)
    );
    assert_eq!(count(&store), 0);
    complete(&mut store, a, &[(1, "profile-first".into(), 1)]);
    let a = issue(&mut store, &h, &private, 181);
    let j = retained(&store, 181);
    assert_eq!(j.artifact.record().entries.len(), 2);
    let mut ranks = std::collections::BTreeMap::new();
    for e in &j.artifact.record().entries {
        let Some(EntityKind::Space(s)) = PhiEntity::decode(e.snapshot.projection.as_ref().unwrap())
            .unwrap()
            .kind
        else {
            panic!()
        };
        let rank = wire::value(&s.rank);
        assert!(rank.updated_at_ms > 1123);
        ranks.insert(
            e.snapshot.local_claim.clone().unwrap(),
            rank.str().to_owned(),
        );
    }
    assert!(ranks[second.as_str()] < ranks[first.as_str()]);
    complete(&mut store, a, &results(&j, 1, 1));
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}
#[test]
fn initial_space_never_sent_delete_keeps_its_runtime_mapping_history_valid() {
    use crate::data::space_deletion::{
        self,
        local::{Decision, Start},
    };
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = create(&mut store, 91);
    let h = round(&mut store, &private, &proof);
    let pending = prepared(&mut store, &h, &private, 180);
    create(&mut store, 92);
    let target = global(&store, &id);
    let Start::Review(a) = store
        .request_local_space_deletion(
            store.token(),
            OperationId::from_bytes([205; 16]),
            id.clone(),
            0,
        )
        .unwrap()
    else {
        panic!()
    };
    let Decision::Dispatch(a) = store
        .finish_local_space_deletion_review(
            a,
            space_deletion::Observation::Present {
                local: id.clone(),
                importing: false,
            },
            0,
        )
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_local_space_deletion(a, space_deletion::Outcome::Hidden, 0, date())
        .unwrap();
    assert!(store.db.query_row("SELECT deleted_before_publish=1 AND server_id IS NULL AND hidden=1 FROM entity_cursors WHERE kind=2 AND identity=?",[target.as_bytes()],|r|r.get::<_,bool>(0)).unwrap());
    assert!(
        store
            .issue_sync_commit(store.token(), pending, &private)
            .is_err()
    );
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}
#[test]
fn initial_space_payload_budget_continues_before_the_unprocessed_row() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    for op in [91, 92] {
        let id = create(&mut store, op);
        store
            .execute_at(
                store.token(),
                &Request {
                    store: store.token().store,
                    operation: OperationId::from_bytes([op + 10; 16]),
                    expected_revision: None,
                    command: Command::EditSpace(EditSpace {
                        id,
                        name: Some("x".repeat(wire::MAX_MESSAGE_BYTES / 2 + 100)),
                        color_hex: None,
                        icon_name: None,
                    }),
                },
                date(),
            )
            .unwrap();
    }
    let h = round(&mut store, &private, &proof);
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([180; 16]),
                &private
            )
            .unwrap(),
        Preparation::Blocked(publish::Block::MetadataPending)
    ));
    assert_eq!(count(&store), 1);
    // The second seed fits its own initialization transaction. Its exact
    // encrypted journal can still exceed the separate artifact budget.
    for _ in 0..3 {
        let result = store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([180; 16]),
                &private,
            )
            .unwrap();
        if matches!(result, Preparation::Blocked(publish::Block::Oversized)) {
            break;
        }
        assert!(matches!(
            result,
            Preparation::Blocked(publish::Block::MetadataPending)
        ));
    }
    assert_eq!(count(&store), 2);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM space_local_state WHERE projection_seed IS NOT NULL",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([181; 16]),
                &private
            )
            .unwrap(),
        Preparation::Blocked(publish::Block::Oversized)
    ));
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}

#[test]
fn initial_space_runtime_origin_without_enrollment_is_never_imported_as_legacy() {
    let f = Fixture::new();
    let db = f.connection();
    db.execute(
        "INSERT INTO spaces VALUES('legacy','Default','Old','','',0,0,?,?,0,0)",
        params![TimestampValue(date()), TimestampValue(date())],
    )
    .unwrap();
    let local = LocalSpaceId::new("legacy".into()).unwrap();
    let uuid = generate_runtime_space_uuid(StoreId::from_bytes([2; 16]), 1, &local);
    db.execute(
        "INSERT INTO space_mappings VALUES(1,'legacy',?,1,3)",
        [uuid.as_bytes()],
    )
    .unwrap();
    db.execute(
        "UPDATE store_meta SET view_revision=1,storage_commit_sequence=2",
        [],
    )
    .unwrap();
    drop(db);
    let before = f.scan();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    assert!(Store::open(&mut control, &f.path).is_err());
    assert_eq!(f.scan(), before);
}

#[test]
fn initial_space_retained_seed_keeps_stamps_unknowns_and_negative_opacity_without_old_mapping_authority()
 {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = create(&mut store, 91);
    let old = PhiEntity {
        kind: Some(EntityKind::Space(SpaceEntity {
            space_uuid: "retired-space".into(),
            profile_uuid: Some(SettingValue::string("retired-profile", 9)),
            name: Some(SettingValue::string("Local 91", 100)),
            color_hex: Some(SettingValue::string("#123", 101)),
            icon_name: Some(SettingValue::string("work", 102)),
            rank: Some(SettingValue::string("Q", 8)),
            theme_id: Some(SettingValue::string("", 103)),
            overlay_opacity_light: Some(SettingValue {
                value: Some(wire::Scalar::Int(-7)),
                updated_at_ms: 104,
                unknown: vec![0xa0, 6, 9],
            }),
            overlay_opacity_dark: Some(SettingValue {
                value: Some(wire::Scalar::Int(-1)),
                updated_at_ms: 105,
                ..Default::default()
            }),
            created_at_ms: 1123,
            unknown: vec![0xa0, 6, 11],
        })),
        unknown: vec![0xa8, 6, 12],
    };
    let seed = crate::values::MetadataSeedValue(
        phi_core::metadata_intent::Seed::from_payload(&old.encode()).unwrap(),
    );
    store
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE space_local_state SET intent=NULL,projection_seed=? WHERE local_id=?",
                params![seed, id.as_str()],
            )?;
            Ok(())
        })
        .unwrap();
    let h = round(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 180);
    let j = retained(&store, 180);
    let sent = PhiEntity::decode(
        j.artifact.record().entries[0]
            .snapshot
            .projection
            .as_ref()
            .unwrap(),
    )
    .unwrap();
    let mut expected = old;
    let Some(EntityKind::Space(s)) = &mut expected.kind else {
        panic!()
    };
    s.space_uuid = global(&store, &id);
    s.profile_uuid = Some(SettingValue::string("account-default", 9));
    assert_eq!(sent, expected);
    complete(&mut store, a, &[(1, "new-space".into(), 1)]);
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}

// Insert-after `CreateSpace` placement against the initial publication.

fn create_after(store: &mut Store<'_, '_>, op: u8, after: &LocalSpaceId) -> LocalSpaceId {
    let Outcome::SpaceCreated { id, .. } = store
        .execute_at(
            store.token(),
            &Request {
                operation: OperationId::from_bytes([op; 16]),
                store: store.token().store,
                expected_revision: None,
                command: Command::CreateSpace(CreateSpace {
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    name: format!("Local {op}"),
                    color_hex: "#123".into(),
                    icon_name: "work".into(),
                    root_title: "Bookmarks".into(),
                    after: Some(after.clone()),
                }),
            },
            date(),
        )
        .unwrap()
    else {
        panic!()
    };
    id
}
fn published_ranks(j: &journal::Journal) -> std::collections::BTreeMap<String, String> {
    j.artifact
        .record()
        .entries
        .iter()
        .map(|e| {
            let Some(EntityKind::Space(s)) =
                PhiEntity::decode(e.snapshot.projection.as_ref().unwrap())
                    .unwrap()
                    .kind
            else {
                panic!()
            };
            (
                e.snapshot.local_claim.clone().unwrap(),
                wire::value(&s.rank).str().to_owned(),
            )
        })
        .collect()
}
fn visible_strip(store: &Store<'_, '_>) -> Vec<String> {
    let mut q = store
        .db
        .prepare("SELECT local_id FROM spaces WHERE visibility=0 ORDER BY display_order,local_id")
        .unwrap();
    q.query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[test]
fn create_space_after_anchor_publishes_one_rank_between_neighbours() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let first = create(&mut store, 91);
    let second = create(&mut store, 92);
    let h = round(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 180);
    let j = retained(&store, 180);
    let ranks = published_ranks(&j);
    assert_eq!(ranks.len(), 2);
    complete(&mut store, a, &results(&j, 1, 1));
    let new = create_after(&mut store, 93, &first);
    assert_eq!(
        visible_strip(&store),
        vec![
            first.as_str().to_owned(),
            new.as_str().to_owned(),
            second.as_str().to_owned()
        ]
    );
    let h = round(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 181);
    let j = retained(&store, 181);
    // Existing ranks stay attributable: only the new Space is written.
    let published = published_ranks(&j);
    assert_eq!(published.len(), 1);
    assert_eq!(
        published[new.as_str()],
        phi_core::rank::between(Some(&ranks[first.as_str()]), Some(&ranks[second.as_str()]))
            .unwrap()
    );
    complete(&mut store, a, &results(&j, 1, 1));
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}

/// Two unpublished Spaces in `(rank, uuid)` order carrying the same rank
/// intent, which is what a concurrent same-slot insertion leaves behind.
fn tied_pair(store: &mut Store<'_, '_>) -> (LocalSpaceId, LocalSpaceId) {
    let x = create(store, 91);
    let y = create(store, 92);
    let epoch = store
        .sync_state(store.token())
        .unwrap()
        .unwrap()
        .enrollment_epoch as u64;
    let uuid = |id: &LocalSpaceId| generate_runtime_space_uuid(store.token().store, epoch, id);
    let (first, second) = if uuid(&x).as_str() < uuid(&y).as_str() {
        (x, y)
    } else {
        (y, x)
    };
    // A reorder that changes positions assigns rank intents; the second one
    // restores the uuid order.
    for (op, order) in [
        (94, vec![second.clone(), first.clone()]),
        (97, vec![first.clone(), second.clone()]),
    ] {
        store
            .execute_at(
                store.token(),
                &Request {
                    store: store.token().store,
                    operation: OperationId::from_bytes([op; 16]),
                    expected_revision: None,
                    command: Command::ReorderSpaces(order),
                },
                date(),
            )
            .unwrap();
    }
    let value = crate::data::space_content::rank(&store.db, first.as_str())
        .unwrap()
        .unwrap();
    // Reuse the accepted reorder stamp: a lifecycle write reserves no logical time.
    let (rank, stamp) = (value.str().to_owned(), value.updated_at_ms);
    let tied = second.clone();
    store
        .commit_lifecycle(move |db| {
            let revision = header(db)?.0 + 1;
            let Ok((plan, _)) = crate::data::space_content::plan_rank(db, tied.as_str(), rank)?
            else {
                panic!()
            };
            crate::data::space_content::apply_intent(db, &plan, stamp, revision)?;
            db.execute(
                "UPDATE spaces SET revision=? WHERE local_id=?",
                params![revision, tied.as_str()],
            )?;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        crate::data::space_content::rank(&store.db, first.as_str())
            .unwrap()
            .unwrap()
            .str(),
        crate::data::space_content::rank(&store.db, second.as_str())
            .unwrap()
            .unwrap()
            .str()
    );
    (first, second)
}

#[test]
fn create_space_after_tied_neighbours_falls_back_to_append() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    paired(&mut store);
    let (first, second) = tied_pair(&mut store);
    assert!(
        !crate::data::sync::metadata::initial_spaces::reference_publication_rewrites_ranks(
            &store.db
        )
        .unwrap()
    );
    // Between the tied pair the publication would have to rewrite `second`.
    let appended = create_after(&mut store, 95, &first);
    assert_eq!(
        visible_strip(&store),
        vec![
            first.as_str().to_owned(),
            second.as_str().to_owned(),
            appended.as_str().to_owned()
        ]
    );
    assert!(
        !crate::data::sync::metadata::initial_spaces::reference_publication_rewrites_ranks(
            &store.db
        )
        .unwrap()
    );
    // After the last tied Space nothing to the right is evicted: it inserts.
    let inserted = create_after(&mut store, 96, &second);
    assert_eq!(
        visible_strip(&store),
        vec![
            first.as_str().to_owned(),
            second.as_str().to_owned(),
            inserted.as_str().to_owned(),
            appended.as_str().to_owned()
        ]
    );
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}

#[test]
fn create_space_placement_check_equals_the_publication_decision() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    paired(&mut store);
    let (first, second) = tied_pair(&mut store);
    let id = LocalSpaceId::new("planned-space".into()).unwrap();
    let new = crate::data::sync::metadata::initial_spaces::CreateSpaceRow {
        id: &id,
        name: "Planned",
        color_hex: "#123",
        icon_name: "work",
    };
    let mut answers = vec![];
    for slot in 0..=2 {
        let mut planned = vec![first.as_str().to_owned(), second.as_str().to_owned()];
        planned.insert(slot, id.as_str().to_owned());
        let check = crate::data::sync::metadata::initial_spaces::placement_rewrites_ranks(
            &store.db, &planned, &new,
        )
        .unwrap();
        // Write exactly that strip and let the publication decide.
        let local = id.clone();
        let source = first.clone();
        store
            .commit_lifecycle(move |db| {
                let revision = header(db)?.0 + 1;
                db.execute("DELETE FROM spaces WHERE local_id=?", [local.as_str()])?;
                db.execute("INSERT INTO spaces SELECT ?,profile_id,'Planned','#123','work',0,0,created_at,updated_at,0,? FROM spaces WHERE local_id=?",params![local.as_str(),revision,source.as_str()])?;
                for (index, row) in planned.iter().enumerate() {
                    db.execute(
                        "UPDATE spaces SET sort_order=?,display_order=? WHERE local_id=?",
                        params![index as i64, index as i64, row],
                    )?;
                }
                Ok(())
            })
            .unwrap();
        let publication =
            crate::data::sync::metadata::initial_spaces::reference_publication_rewrites_ranks(
                &store.db,
            )
            .unwrap();
        assert_eq!(check, publication, "slot {slot}");
        answers.push(check);
    }
    assert_eq!(answers, vec![false, true, false]);
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}
