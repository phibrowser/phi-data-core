//! Exact local Space tombstone history survives physical parent deletion.
use super::*;
use crate::data::space_deletion::{self as space_delete, local as local_delete};
use phi_core::sync::space_deletion::RETENTION_MS;
#[path = "data_profile_rule_cascade_tests.rs"]
mod rules;

pub(super) fn child_payload(name: &str, stamp: i64) -> Vec<u8> {
    let mut p = PhiEntity::decode(&payload("child-space", name, stamp)).unwrap();
    let Some(EntityKind::Space(s)) = &mut p.kind else {
        panic!()
    };
    s.profile_uuid = Some(SettingValue::string("ordinary", 1));
    p.encode()
}
pub(super) fn start_round(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> sync::Handle {
    let now = store.sync_session.observed_time();
    store
        .request_sync(store.token(), now, phi_core::sync::schedule::Demand::User)
        .unwrap();
    let a = store
        .begin_sync_round(store.token(), domain(), proof, private, now)
        .unwrap();
    let h = a.handle().clone();
    let mut profiles = vec![NativeProfile {
        id: LocalProfileId::new("Default".into()).unwrap(),
        name: "Local".into(),
        device_only: false,
    }];
    if store
        .db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id='Ordinary' AND availability=0)",
            [],
            |r| r.get::<_, bool>(0),
        )
        .unwrap()
    {
        profiles.push(NativeProfile {
            id: local(),
            name: "Work".into(),
            device_only: false,
        });
    }
    store
        .finish_sync_inventory(a, InventoryResult::Observed(profiles))
        .unwrap();
    h
}
pub(super) fn round(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> sync::Handle {
    let h = start_round(store, private, proof);
    finish(store, &h, private, &page(b"child-round", false, &[])).unwrap();
    h
}
pub(super) fn live_child(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> LocalSpaceId {
    mapped_ordinary(store, private, proof);
    let h = start_round(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(
            b"child-seed",
            false,
            &[
                arrival(1, &child_payload("Child", 20)),
                arrival(1, &payload("survivor-space", "Survivor", 20)),
                arrival(
                    1,
                    &PhiEntity {
                        kind: Some(EntityKind::Setting(wire::SettingEntity {
                            values: [(
                                "PhiDefaultSpaceUuid".into(),
                                SettingValue::string("survivor-space", 50),
                            )]
                            .into(),
                            ..Default::default()
                        })),
                        ..Default::default()
                    }
                    .encode(),
                ),
            ],
        ),
    )
    .unwrap();
    while store
        .materialize_sync_spaces(store.token(), &h, 1000)
        .unwrap()
        .more
    {}
    LocalSpaceId::new(store.db.query_row("SELECT local_claim FROM entity_cursors WHERE kind=2 AND identity=CAST('child-space' AS BLOB)", [], |r|r.get(0)).unwrap()).unwrap()
}
fn seed(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> LocalSpaceId {
    let id = live_child(store, private, proof);
    let local_delete::Start::Review(a) = store
        .request_local_space_deletion(
            store.token(),
            OperationId::from_bytes([246; 16]),
            id.clone(),
            0,
        )
        .unwrap()
    else {
        panic!()
    };
    let local_delete::Decision::Dispatch(a) = store
        .finish_local_space_deletion_review(
            a,
            space_delete::Observation::Present {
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
        .finish_local_space_deletion(a, space_delete::Outcome::Hidden, 0, date())
        .unwrap();
    id
}
pub(super) fn parent_complete(store: &mut Store<'_, '_>) {
    reserve(store);
    let a = dispatch(store);
    store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
        .unwrap();
}
fn child_state(store: &Store<'_, '_>) -> (bool, bool, Option<i64>, i64, Option<i64>) {
    store.db.query_row("SELECT pending_delete,hidden,deleted_at_ms,delete_rejections,purged_at_ms FROM entity_cursors WHERE kind=2 AND identity=CAST('child-space' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap()
}

fn next_child(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
    op: u8,
) -> (publish::Attempt, journal::Journal) {
    for offset in 0..3 {
        let a = issue(store, h, private, op + offset);
        let ids = store
            .db
            .prepare("SELECT batch_uuid FROM prepared_batches WHERE status=1")
            .unwrap()
            .query_map([], |r| r.get::<_, Vec<u8>>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let j = ids
            .into_iter()
            .map(|id| {
                journal::read(&store.db, BatchId::from_bytes(id.try_into().unwrap()))
                    .unwrap()
                    .unwrap()
            })
            .find(|j| j.artifact.request().body() == a.body())
            .unwrap();
        if j.artifact
            .record()
            .entries
            .iter()
            .all(|e| e.snapshot.key.kind == Kind::Profile)
        {
            complete(store, a, &results(&j, 1, 2));
            continue;
        }
        assert_eq!(j.artifact.record().entries.len(), 1);
        assert_eq!(
            j.artifact.record().entries[0].snapshot.key.identity,
            b"child-space"
        );
        return (a, j);
    }
    panic!("child publication did not follow Profile section")
}

#[test]
fn profile_mapped_child_unknown_publication_replays_exactly_after_parent_completion_and_restart() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = seed(&mut store, &private, &proof);
    let h = round(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 247);
    let exact = a.body().to_vec();
    let j = retained(&store, 247);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.key.identity,
        b"child-space"
    );
    assert!(j.artifact.record().entries[0].snapshot.deleted);
    parent_complete(&mut store);
    assert!(sync::metadata::space_retention::absent(&store.db, id.as_str()).unwrap());
    assert_eq!(child_state(&store), (true, false, None, 0, None));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = round(&mut store, &private, &proof);
    let (a, replay) = next_child(&mut store, &h, &private, 248);
    assert_eq!(replay.artifact.record(), j.artifact.record());
    assert_eq!(a.body(), exact);
    complete(&mut store, a, &results(&j, 1, 2));
    assert_eq!(child_state(&store), (false, true, Some(0), 0, None));
    let h = round(&mut store, &private, &proof);
    assert_eq!(
        store
            .sweep_sync_space_retention(store.token(), &h, RETENTION_MS)
            .unwrap()
            .purged,
        0
    );
    let h = round(&mut store, &private, &proof);
    assert_eq!(
        store
            .sweep_sync_space_retention(store.token(), &h, RETENTION_MS + 1)
            .unwrap()
            .purged,
        1
    );
    assert_eq!(
        child_state(&store),
        (false, true, Some(0), 0, Some(RETENTION_MS + 1))
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT format_version FROM host_effects WHERE kind=6",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn profile_mapped_child_ack_during_unknown_parent_preserves_reserved_domain_and_defers_retention() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = seed(&mut store, &private, &proof);
    let h = round(&mut store, &private, &proof);
    let (a, j) = next_child(&mut store, &h, &private, 240);
    reserve(&mut store);
    let parent = dispatch(&mut store);
    assert_eq!(
        complete(&mut store, a, &results(&j, 1, 2)),
        publish::Progress::Accepted
    );
    let h = round(&mut store, &private, &proof);
    let p = store
        .sweep_sync_space_retention(store.token(), &h, RETENTION_MS + 1)
        .unwrap();
    assert_eq!((p.purged, p.deferred), (0, 1));
    store
        .finish_profile_deletion_at(parent, NativeResult::Deleted, 0, 100)
        .unwrap();
    assert!(sync::metadata::space_retention::absent(&store.db, id.as_str()).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = round(&mut store, &private, &proof);
    assert_eq!(
        store
            .sweep_sync_space_retention(store.token(), &h, RETENTION_MS + 1)
            .unwrap()
            .purged,
        1
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn profile_mapped_child_conflict_harvests_new_identity_without_rematerializing_then_three_invalids_finish()
 {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = seed(&mut store, &private, &proof);
    parent_complete(&mut store);
    let h = round(&mut store, &private, &proof);
    let (a, j) = next_child(&mut store, &h, &private, 240);
    assert_eq!(
        complete(&mut store, a, &results(&j, 2, 8)),
        publish::Progress::PullRequired
    );
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"child-conflict",
            false,
            &[arrival(8, &child_payload("Peer update", 100))],
        ),
    )
    .unwrap();
    for i in 0..3 {
        let h = round(&mut store, &private, &proof);
        let (a, j) = next_child(&mut store, &h, &private, 242 + i * 3);
        assert_eq!(
            j.artifact.record().entries[0].snapshot.base_server_version,
            8
        );
        assert_eq!(
            complete(&mut store, a, &results(&j, 4, 0)),
            publish::Progress::RetryLater
        );
        assert_eq!(
            child_state(&store),
            (i < 2, i == 2, (i == 2).then_some(0), i64::from(i + 1), None)
        );
        assert!(sync::metadata::space_retention::absent(&store.db, id.as_str()).unwrap());
    }
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn profile_mapped_child_missing_cursor_or_forged_association_refuses_mount_without_writes() {
    for sql in [
        "DELETE FROM entity_cursors WHERE kind=2 AND identity=CAST('child-space' AS BLOB)",
        "UPDATE entity_cursors SET delete_decided_at=delete_decided_at+1 WHERE kind=2 AND identity=CAST('child-space' AS BLOB)",
        "UPDATE entity_cursors SET pending_delete=0 WHERE kind=2 AND identity=CAST('child-space' AS BLOB)",
        "INSERT INTO space_mappings VALUES(1,'new-claim',CAST('child-space' AS BLOB),1,0)",
        "UPDATE host_effects SET mapping_revision=mapping_revision+1 WHERE kind=6",
        "DELETE FROM lifecycle_journals WHERE kind=13",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        seed(&mut store, &private, &proof);
        parent_complete(&mut store);
        store.db.execute_batch(sql).unwrap();
        let before = f.scan();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(before, f.scan());
    }
}

#[test]
fn profile_mapped_child_parent_commit_faults_keep_mapping_or_complete_all_exact_histories() {
    for fault in [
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
        let id = seed(&mut store, &private, &proof);
        reserve(&mut store);
        let a = dispatch(&mut store);
        let before = f.scan();
        if fault.is_none() {
            store.db.execute_batch("CREATE TEMP TRIGGER reject_child_mapping BEFORE DELETE ON space_mappings BEGIN SELECT RAISE(ABORT,'mapping fault'); END").unwrap();
        }
        store.failure = fault;
        assert!(
            store
                .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
                .is_err()
        );
        if fault != Some(Failure::Commit) {
            assert_eq!(before, f.scan());
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if fault != Some(Failure::Commit) {
            let Work::Lookup(a) = store
                .issue_profile_deletion(store.token(), op(), 0)
                .unwrap()
            else {
                panic!()
            };
            store
                .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
                .unwrap();
        }
        assert!(sync::metadata::space_retention::absent(&store.db, id.as_str()).unwrap());
        assert_eq!(child_state(&store), (true, false, None, 0, None));
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn profile_mapped_child_retention_faults_atomically_append_purge_and_trim_cursor_after_parent() {
    for fault in [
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
        seed(&mut store, &private, &proof);
        parent_complete(&mut store);
        let h = round(&mut store, &private, &proof);
        let (a, j) = next_child(&mut store, &h, &private, 240);
        complete(&mut store, a, &results(&j, 1, 2));
        let h = round(&mut store, &private, &proof);
        let before = f.scan();
        if fault.is_none() {
            store.db.execute_batch("CREATE TEMP TRIGGER reject_child_trim BEFORE UPDATE ON entity_cursors WHEN NEW.kind=2 AND NEW.purged_at_ms IS NOT NULL BEGIN SELECT RAISE(ABORT,'trim fault'); END").unwrap();
        }
        store.failure = fault;
        assert!(
            store
                .sweep_sync_space_retention(store.token(), &h, RETENTION_MS + 1)
                .is_err()
        );
        if fault != Some(Failure::Commit) {
            assert_eq!(before, f.scan());
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            child_state(&store).4,
            (fault == Some(Failure::Commit)).then_some(RETENTION_MS + 1)
        );
        let proof = fresh(&mut store, &private);
        let h = round(&mut store, &private, &proof);
        assert_eq!(
            store
                .sweep_sync_space_retention(store.token(), &h, RETENTION_MS + 1)
                .unwrap()
                .purged,
            usize::from(fault != Some(Failure::Commit))
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn profile_mapped_child_retired_parent_and_native_receipts_survive_actual_account_cleanup() {
    use crate::data::cleanup::{Artifact, ArtifactResult, ArtifactState, Mode};
    for purged in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let id = seed(&mut store, &private, &proof);
        parent_complete(&mut store);
        let h = round(&mut store, &private, &proof);
        let (a, j) = next_child(&mut store, &h, &private, 240);
        complete(&mut store, a, &results(&j, 1, 2));
        if purged {
            let h = round(&mut store, &private, &proof);
            assert_eq!(
                store
                    .sweep_sync_space_retention(store.token(), &h, RETENTION_MS + 1)
                    .unwrap()
                    .purged,
                1
            );
        }
        let cleanup = OperationId::from_bytes([233; 16]);
        store
            .stage_sync_cleanup(
                store.token(),
                cleanup,
                OperationId::from_bytes([191; 16]),
                Mode::Reconfigure,
            )
            .unwrap();
        cleanup_tests::quiesce(&mut store, cleanup);
        store
            .retire_local_sync_metadata(store.token(), cleanup)
            .unwrap();
        let a = store
            .issue_cleanup_artifact_lookup(store.token(), cleanup)
            .unwrap();
        let c = a.cleanup();
        let mut host = ArtifactState {
            reference: c.host_reference.clone().unwrap(),
            enrollment_epoch: c.enrollment_epoch,
            retired_revision: c.retired_revision.unwrap(),
            manifest_version: 1,
            quiesced: true,
            receipt: false,
            removed: vec![],
        };
        store
            .finish_cleanup_artifacts(a, ArtifactResult::State(host.clone()))
            .unwrap();
        let a = store
            .issue_cleanup_artifact_removal(store.token(), cleanup)
            .unwrap();
        host.removed = Artifact::ALL.to_vec();
        host.receipt = true;
        store
            .finish_cleanup_artifacts(a, ArtifactResult::State(host))
            .unwrap();
        store.complete_sync_cleanup(store.token(), cleanup).unwrap();
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM entity_cursors", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM host_effects WHERE kind=6", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap(),
            1
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(sync::metadata::space_retention::absent(&store.db, id.as_str()).unwrap());
        assert!(matches!(
            store
                .lookup_local_space_deletion(store.token(), OperationId::from_bytes([246; 16]), 0)
                .unwrap(),
            local_delete::Work::Done(_)
        ));
        assert_eq!(
            store
                .sweep_local_space_retention(store.token(), None, RETENTION_MS + 2)
                .unwrap()
                .purged,
            0
        );
    }
}
