use super::*;
use crate::data::sync::{
    journal,
    publish::{self, Preparation},
};
use phi_core::{ids::BatchId, projection::Kind};

#[path = "data_profile_content_tests.rs"]
mod profile_content_tests;
#[path = "data_sync_profile_convergence_tests.rs"]
mod profile_convergence;
#[path = "data_profile_creation_tests.rs"]
mod profile_creation_tests;
#[path = "data_sync_profile_reclaim_tests.rs"]
mod profile_reclaim;
#[path = "data_profile_rename_tests.rs"]
mod profile_rename_tests;
#[path = "data_space_content_tests.rs"]
mod space_content;
#[path = "data_space_opacity_tests.rs"]
mod space_opacity;
#[path = "data_space_order_tests.rs"]
mod space_order;
#[path = "data_space_palette_tests.rs"]
mod space_palette;
#[path = "data_space_presentation_tests.rs"]
mod space_presentation;
#[path = "data_space_theme_tests.rs"]
mod space_theme;

#[path = "data_sync_profile_delete_tests.rs"]
mod deletion_tests;
#[path = "data_sync_space_seed_tests.rs"]
mod initial_space_tests;
#[path = "data_sync_profile_seed_tests.rs"]
mod initial_tests;
#[path = "data_sync_local_space_delete_tests.rs"]
mod local_space_delete_tests;
#[path = "data_sync_rebatch_tests.rs"]
mod rebatch_tests;
#[path = "data_sync_reconcile_tests.rs"]
mod reconcile_tests;

fn payload(id: &str, name: &str, stamp: i64) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::Space(SpaceEntity {
            space_uuid: id.into(),
            name: Some(SettingValue::string(name, stamp)),
            profile_uuid: Some(SettingValue::string("account-default", 1)),
            rank: Some(SettingValue::string("V", 1)),
            created_at_ms: 100,
            unknown: vec![0xa0, 6, 7],
            ..Default::default()
        })),
        unknown: vec![0xa8, 6, 9],
    }
    .encode()
}
fn setup(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    profiles: bool,
    count: usize,
) -> (sync::Handle, Vec<Vec<u8>>) {
    let p = profile("account-default", "", 20);
    let mut first = vec![arrival(1, &p)];
    for n in 0..count {
        first.push(arrival(1, &payload(&format!("space-{n:02}"), "Winner", 20)));
    }
    let h = begin(store, private, proof);
    finish(store, &h, private, &page(b"first", false, &first)).unwrap();
    while store
        .materialize_sync_spaces(store.token(), &h, 1000)
        .unwrap()
        .more
    {}
    let mut second = vec![];
    if profiles {
        second.push(arrival(2, &profile("account-default", "", 5)));
    }
    for n in 0..count {
        second.push(arrival(
            2,
            &payload(&format!("space-{n:02}"), "Losing peer", 5),
        ));
    }
    let h = begin(store, private, proof);
    finish(store, &h, private, &page(b"owed", false, &second)).unwrap();
    while store
        .materialize_sync_spaces(store.token(), &h, 1000)
        .unwrap()
        .more
    {}
    (h, second)
}
// Metadata scenarios start after the newly implemented initial Settings section.
// Settle its real immutable request/receipt; never skip it through a test flag.
fn settle_initial_settings(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
) {
    let Some(snapshot) = crate::data::settings::sync::publication(&store.db).unwrap() else {
        return;
    };
    let bytes = snapshot.projection.as_deref().unwrap();
    let Some(EntityKind::Setting(settings)) = PhiEntity::decode(bytes).unwrap().kind else {
        panic!()
    };
    assert_eq!(
        settings.values.len(),
        2,
        "metadata harness only settles the two owner registers"
    );
    let previous: Option<Vec<u8>> = store
        .db
        .query_row(
            "SELECT server_payload FROM entity_cursors WHERE kind=1",
            [],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
        .flatten();
    let expected_role = previous
        .as_deref()
        .and_then(|raw| {
            let Some(EntityKind::Setting(settings)) = PhiEntity::decode(raw).unwrap().kind else {
                panic!()
            };
            settings.values.get("PhiDefaultSpaceUuid").cloned()
        })
        .unwrap_or_else(|| SettingValue::string("default-space", 0));
    assert_eq!(
        settings.values.get("PhiDefaultSpaceUuid"),
        Some(&expected_role),
        "publishing the missing scope seed must retain the accepted default role"
    );
    assert_eq!(
        settings.values.get("PhiPinnedTabScope"),
        Some(&SettingValue::string(
            phi_core::settings::pin_scope::name(
                store
                    .inspect_pin_scope(store.token())
                    .unwrap()
                    .unwrap()
                    .actual
            ),
            0,
        ))
    );
    let mut id = *b"settings-fixture";
    id[8..].copy_from_slice(&header(&store.db).unwrap().1.to_be_bytes());
    let operation = OperationId::from_bytes(id);
    match store
        .prepare_sync_settings(store.token(), h, operation, private)
        .unwrap()
    {
        Preparation::Ready(p) => {
            let a = store.issue_sync_commit(store.token(), p, private).unwrap();
            let j = journal::read(&store.db, BatchId::from_bytes(id))
                .unwrap()
                .unwrap();
            assert_eq!(
                j.artifact.record().entries[0].snapshot.key.kind,
                Kind::Settings
            );
            let next =
                u64::try_from(j.artifact.record().entries[0].snapshot.base_server_version + 1)
                    .unwrap();
            complete(store, a, &results(&j, 1, next));
        }
        Preparation::NoChange => {}
        other => panic!("initial settings could not settle: {other:?}"),
    }
}
fn prepared(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
    op: u8,
) -> publish::Prepared {
    settle_initial_settings(store, h, private);
    for _ in 0..128 {
        match store
            .prepare_sync_next(store.token(), h, OperationId::from_bytes([op; 16]), private)
            .unwrap()
        {
            Preparation::Ready(p) => return p,
            Preparation::Blocked(publish::Block::MetadataPending) => {
                store
                    .materialize_sync_spaces(store.token(), h, 1000)
                    .unwrap();
            }
            other => panic!("not ready: {other:?}"),
        }
    }
    panic!("bounded work did not progress")
}
fn issue(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
    op: u8,
) -> publish::Attempt {
    let p = prepared(store, h, private, op);
    store.issue_sync_commit(store.token(), p, private).unwrap()
}
fn retained(store: &Store<'_, '_>, op: u8) -> journal::Journal {
    journal::read(&store.db, BatchId::from_bytes([op; 16]))
        .unwrap()
        .unwrap()
}
fn response(entries: &[(u64, String, u64)]) -> Vec<u8> {
    let items: Vec<u8> = entries
        .iter()
        .flat_map(|(code, id, v)| {
            [
                vec![11],
                int(2, *code),
                bytes(3, id.as_bytes()),
                int(6, *v),
                vec![12],
            ]
            .concat()
        })
        .collect();
    [bytes(1, &items), int(4, 0), bytes(6, b"birthday")].concat()
}
fn results(j: &journal::Journal, code: u64, version: u64) -> Vec<(u64, String, u64)> {
    j.artifact
        .record()
        .entries
        .iter()
        .enumerate()
        .map(|(i, e)| {
            (
                code,
                e.snapshot
                    .base_server_id
                    .clone()
                    .unwrap_or_else(|| format!("new-{i}")),
                version,
            )
        })
        .collect()
}
fn complete(
    store: &mut Store<'_, '_>,
    a: publish::Attempt,
    entries: &[(u64, String, u64)],
) -> publish::Progress {
    let monotonic_ms = store.sync_session.observed_time();
    store
        .finish_sync_commit(
            a,
            HttpResponse {
                headers: &[],
                received: ReceivedAt {
                    wall_ms: 0,
                    monotonic_ms,
                },
                status: 200,
                body: &response(entries),
            },
        )
        .unwrap()
}
type Current = (
    Option<String>,
    i64,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);
fn current(store: &Store<'_, '_>, kind: Kind, id: &str) -> Current {
    store.db.query_row("SELECT server_id,server_version,server_payload,reconciled_payload,pending_outbound FROM entity_cursors WHERE kind=? AND identity=?",params![kind as u8,id.as_bytes()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap()
}

#[test]
fn initial_settings_precede_profiles_then_spaces_across_25_entry_batches() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, _) = setup(&mut store, &private, &proof, true, 27);
    let Preparation::Ready(p) = store
        .prepare_sync_next(
            store.token(),
            &h,
            OperationId::from_bytes([179; 16]),
            &private,
        )
        .unwrap()
    else {
        panic!("initial Settings first")
    };
    let j = retained(&store, 179);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.key.kind,
        Kind::Settings
    );
    let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
    complete(&mut store, a, &results(&j, 1, 1));

    for (op, kind, count) in [
        (180, Kind::Profile, 1),
        (181, Kind::Space, 25),
        (182, Kind::Space, 2),
    ] {
        let a = issue(&mut store, &h, &private, op);
        let j = retained(&store, op);
        assert_eq!(j.artifact.record().entries.len(), count);
        assert!(
            j.artifact
                .record()
                .entries
                .iter()
                .all(|e| e.snapshot.key.kind == kind)
        );
        for e in &j.artifact.record().entries {
            if kind == Kind::Space {
                assert_eq!(
                    e.snapshot.dependencies,
                    vec![EntityKey {
                        kind: Kind::Profile,
                        identity: b"account-default".to_vec()
                    }]
                );
            }
        }
        assert_eq!(
            complete(&mut store, a, &results(&j, 1, 3)),
            publish::Progress::Accepted
        );
    }
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([183; 16]),
                &private
            )
            .unwrap(),
        Preparation::NoChange
    ));
    for n in 0..27 {
        let c = current(&store, Kind::Space, &format!("space-{n:02}"));
        assert_eq!(c.2, c.3);
        assert_eq!(c.1, 3);
    }
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn partial_acceptance_and_conflict_commit_together_and_retry_only_the_remaining_entry() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, _) = setup(&mut store, &private, &proof, false, 2);
    let a = issue(&mut store, &h, &private, 180);
    let j = retained(&store, 180);
    let mut r = results(&j, 1, 3);
    r[1].0 = 2;
    assert_eq!(complete(&mut store, a, &r), publish::Progress::PullRequired);
    assert_eq!(current(&store, Kind::Space, "space-00").1, 3);
    assert!(current(&store, Kind::Space, "space-01").2.is_none());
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
                body: &page(
                    b"replay",
                    false,
                    &[arrival(3, &payload("space-01", "Losing peer", 5))],
                ),
            },
            &private,
        )
        .unwrap();
    let a = issue(&mut store, &h, &private, 181);
    let j = retained(&store, 181);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.key.identity,
        b"space-01"
    );
    assert_eq!(
        complete(&mut store, a, &results(&j, 1, 4)),
        publish::Progress::Accepted
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn an_unknown_batch_restarts_with_exact_bytes_and_its_ack_cannot_clear_a_new_local_intent() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, _) = setup(&mut store, &private, &proof, false, 1);
    let a = issue(&mut store, &h, &private, 180);
    let exact = a.body().to_vec();
    store.fail_sync_commit(a).unwrap();
    // Synthetic already-committed local command boundary. This test verifies
    // receipt concurrency; it does not claim a native/local metadata command API.
    let newer = payload("space-00", "New local edit", 100);
    store.commit_lifecycle(|db|{db.execute("UPDATE spaces SET name='New local edit',revision=(SELECT view_revision+1 FROM store_meta) WHERE local_id=(SELECT local_claim FROM entity_cursors WHERE kind=2)",[])?;db.execute("UPDATE entity_cursors SET pending_outbound=? WHERE kind=2",[&newer])?;Ok(())}).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"fresh", false, &[])).unwrap();
    let a = issue(&mut store, &h, &private, 181);
    assert_eq!(a.body(), exact);
    let j = retained(&store, 180);
    complete(&mut store, a, &results(&j, 1, 3));
    let c = current(&store, Kind::Space, "space-00");
    assert_eq!(c.4, Some(newer.clone()));
    assert_ne!(c.2, Some(newer.clone()));
    let a = issue(&mut store, &h, &private, 182);
    let j = retained(&store, 182);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.projection,
        Some(newer.clone())
    );
    complete(&mut store, a, &results(&j, 1, 4));
    let c = current(&store, Kind::Space, "space-00");
    assert_eq!(c.2, Some(newer.clone()));
    assert_eq!(c.3, Some(newer));
    assert!(c.4.is_none());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn invalid_repair_reinterprets_identical_replayed_ciphertext_and_keeps_the_three_attempt_bound() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (mut h, original) = setup(&mut store, &private, &proof, false, 1);
    for n in 0..4 {
        let a = issue(&mut store, &h, &private, 180 + n);
        let j = retained(&store, 180 + n);
        let progress = complete(&mut store, a, &results(&j, 4, 0));
        assert_eq!(
            progress,
            if n == 3 {
                publish::Progress::Blocked(publish::Block::RepairRequired)
            } else {
                publish::Progress::RetryLater
            }
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT rejection_count FROM live_rejections WHERE kind=2",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            i64::from(n)
        );
        drop(store);
        store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        h = begin(&mut store, &private, &proof);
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
                    body: &page(b"identical", false, &original),
                },
                &private,
            )
            .unwrap();
        assert!(current(&store, Kind::Space, "space-00").2.is_some());
    }
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([190; 16]),
                &private
            )
            .unwrap(),
        Preparation::Blocked(publish::Block::RepairRequired)
    ));
}

#[test]
fn a_lower_replayed_version_is_held_instead_of_proving_absence_after_conflict() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, original) = setup(&mut store, &private, &proof, false, 1);
    let a = issue(&mut store, &h, &private, 180);
    let j = retained(&store, 180);
    assert_eq!(
        complete(&mut store, a, &results(&j, 2, 10)),
        publish::Progress::PullRequired
    );
    finish(&mut store, &h, &private, &page(b"older", false, &original)).unwrap();
    let c = current(&store, Kind::Space, "space-00");
    assert_eq!(c.1, 10);
    assert!(c.0.is_some());
    assert!(c.2.is_none());
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE disposition=0 AND inferred_kind=2",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert!(!matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([181; 16]),
                &private
            )
            .unwrap(),
        Preparation::Ready(_)
    ));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn invalid_profile_repair_reinterprets_the_exact_already_consumed_ciphertext() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, original) = setup(&mut store, &private, &proof, true, 0);
    let a = issue(&mut store, &h, &private, 180);
    let j = retained(&store, 180);
    complete(&mut store, a, &results(&j, 4, 0));
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"same-profile", false, &original),
    )
    .unwrap();
    let c = current(&store, Kind::Profile, "account-default");
    assert_eq!(c.1, 2);
    assert_eq!(c.2, Some(profile("account-default", "", 5)));
    let _a = issue(&mut store, &h, &private, 181);
    assert_eq!(
        retained(&store, 181).artifact.record().entries[0]
            .snapshot
            .base_server_version,
        2
    );
}

#[test]
fn missing_response_entries_never_ack_a_prefix_and_receipt_faults_rollback_all_metadata() {
    for failure in [
        None,
        Some(Failure::SyncMetadataReceipt(0)),
        Some(Failure::SyncMetadataReceipt(1)),
        Some(Failure::SyncCommit(0)),
        Some(Failure::Sequence),
        Some(Failure::Commit),
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (h, _) = setup(&mut store, &private, &proof, false, 2);
        let a = issue(&mut store, &h, &private, 180);
        let j = retained(&store, 180);
        let before = f.scan();
        let mut r = results(&j, 1, 3);
        if failure.is_none() {
            r.pop();
        }
        store.failure = failure;
        let result = store.finish_sync_commit(
            a,
            HttpResponse {
                headers: &[],
                received: ReceivedAt {
                    wall_ms: 0,
                    monotonic_ms: 0,
                },
                status: 200,
                body: &response(&r),
            },
        );
        store.failure = None;
        if failure.is_none() {
            assert_eq!(result.unwrap(), publish::Progress::RetryLater);
            assert_eq!(
                retained(&store, 180).status,
                journal::Status::OutcomeUnknown
            );
            assert_eq!(current(&store, Kind::Space, "space-00").1, 2);
        } else {
            assert!(result.is_err());
            if failure != Some(Failure::Commit) {
                assert_eq!(f.scan(), before);
            }
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        for n in 0..2 {
            assert_eq!(
                current(&store, Kind::Space, &format!("space-{n:02}")).1,
                if failure == Some(Failure::Commit) {
                    3
                } else {
                    2
                }
            );
        }
    }
}

#[test]
fn a_recreated_profile_must_be_accepted_before_its_space_can_publish() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, _) = setup(&mut store, &private, &proof, true, 1);
    let a = issue(&mut store, &h, &private, 180);
    let j = retained(&store, 180);
    complete(&mut store, a, &results(&j, 4, 0));
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"absent", false, &[])).unwrap();
    let p = prepared(&mut store, &h, &private, 181);
    let j = retained(&store, 181);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.key.kind,
        Kind::Profile
    );
    assert_eq!(
        j.artifact.record().entries[0].snapshot.base_server_version,
        0
    );
    let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
    assert!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([182; 16]),
                &private
            )
            .is_err()
    );
    // The invalid concurrent prepare retires that owner, so its late callback
    // cannot release a dependency. A new owner must settle the uncertain create.
    assert!(
        store
            .finish_sync_commit(
                a,
                HttpResponse {
                    headers: &[],
                    received: ReceivedAt {
                        wall_ms: 0,
                        monotonic_ms: 0
                    },
                    status: 200,
                    body: &response(&results(&j, 1, 3))
                }
            )
            .is_err()
    );
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"retry", false, &[])).unwrap();
    let a = issue(&mut store, &h, &private, 183);
    complete(&mut store, a, &results(&j, 1, 3));
    let _a = issue(&mut store, &h, &private, 184);
    assert_eq!(
        retained(&store, 184).artifact.record().entries[0]
            .snapshot
            .key
            .kind,
        Kind::Space
    );
}

#[test]
fn a_scoped_conflict_retry_does_not_retry_transient_siblings_in_the_same_round() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, _) = setup(&mut store, &private, &proof, false, 3);
    let a = issue(&mut store, &h, &private, 180);
    let j = retained(&store, 180);
    let mut r = results(&j, 1, 3);
    r[1].0 = 2;
    r[2].0 = 6;
    r[2].2 = 0;
    assert_eq!(complete(&mut store, a, &r), publish::Progress::PullRequired);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"conflict",
            false,
            &[arrival(3, &payload("space-01", "Losing peer", 5))],
        ),
    )
    .unwrap();
    let a = issue(&mut store, &h, &private, 181);
    let j = retained(&store, 181);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.key.identity,
        b"space-01"
    );
    complete(&mut store, a, &results(&j, 1, 4));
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
    let c = current(&store, Kind::Space, "space-02");
    assert_eq!(c.1, 2);
    assert_ne!(c.2, c.3);
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"later", false, &[])).unwrap();
    let _a = issue(&mut store, &h, &private, 183);
    let j = retained(&store, 183);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.key.identity,
        b"space-02"
    );
}

#[test]
fn an_accepted_metadata_receipt_resolves_late_older_tombstones_without_invented_arrivals() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, _) = setup(&mut store, &private, &proof, false, 1);
    let a = issue(&mut store, &h, &private, 180);
    let j = retained(&store, 180);
    let key = j.artifact.record().entries[0].snapshot.key.clone();
    complete(&mut store, a, &results(&j, 1, 3));
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"late-delete",
            false,
            &[entity(&key.tag().unwrap(), 2, true, b"")],
        ),
    )
    .unwrap();
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM unmatched_tombstones", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE server_version=3",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    let resolved:(i64,i64)=store.db.query_row("SELECT disposition,resolved_by_version FROM unreadable_arrivals WHERE tag_hash=? AND server_version=2",[key.tag().unwrap()],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
    assert_eq!(resolved, (4, 3));
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert!(current(&store, Kind::Space, "space-00").2.is_some());
    let mut false_receipt = results(&j, 1, 4);
    false_receipt[0].2 = 4;
    store
        .db
        .execute(
            "UPDATE prepared_batches SET response=? WHERE batch_uuid=?",
            params![
                response(&false_receipt),
                BatchId::from_bytes([180; 16]).as_bytes().as_slice()
            ],
        )
        .unwrap();
    drop(store);
    let before = f.scan();
    assert!(Store::open(&mut control, &f.path).is_err());
    assert_eq!(f.scan(), before);
}

#[test]
fn a_native_effect_operation_cannot_be_reused_for_a_settings_publication() {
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
            b"rename",
            false,
            &[arrival(1, &profile("account-default", "Native target", 30))],
        ),
    )
    .unwrap();
    let operation = OperationId::from_bytes([180; 16]);
    store
        .prepare_sync_profile_name(
            store.token(),
            &h,
            operation,
            phi_core::ids::ProfileUuid::new("account-default".into()).unwrap(),
        )
        .unwrap();
    let value = SettingValue {
        value: Some(Scalar::Bool(false)),
        ..Default::default()
    };
    store.commit_lifecycle(|db|{db.execute("INSERT INTO setting_values(key,value_kind,bool_value,stamp,stamped_signature,applicability,adoption_state,revision) VALUES('PhiSelectionTintEnabled',1,0,0,?,0,0,0)",[phi_core::merge::value_signature(&value)])?;Ok(())}).unwrap();
    let command = Request {
        operation: OperationId::from_bytes([181; 16]),
        store: store.token.store,
        expected_revision: None,
        command: Command::EditSetting {
            key: phi_core::settings::Key::SelectionTint,
            value: Scalar::Bool(true),
        },
    };
    assert!(matches!(
        store.execute_at(store.token(), &command, date()).unwrap(),
        Outcome::Changed(_)
    ));
    assert!(matches!(
        store.prepare_sync_settings(store.token(), &h, operation, &private),
        Err(Error::OperationIdConflict)
    ));
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM prepared_batches", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn a_new_arrival_merges_pending_inbound_and_local_outbound_instead_of_dropping_either() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    setup(&mut store, &private, &proof, false, 1);
    store
        .commit_lifecycle(|db| {
            db.execute("UPDATE spaces SET visibility=1", [])?;
            Ok(())
        })
        .unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"pending",
            false,
            &[arrival(3, &payload("space-00", "Remote pending", 40))],
        ),
    )
    .unwrap();
    let newest = payload("space-00", "Local newest", 60);
    // Synthetic committed local edit while native/owner landing was parked.
    store.commit_lifecycle(|db|{db.execute("UPDATE entity_cursors SET pending_outbound=? WHERE kind=2",[&newest])?;db.execute("UPDATE spaces SET name='Local newest',visibility=0,revision=(SELECT view_revision+1 FROM store_meta)",[])?;Ok(())}).unwrap();
    let remote = payload("space-00", "New remote, older than local", 50);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"merge", false, &[arrival(4, &remote)]),
    )
    .unwrap();
    let c = current(&store, Kind::Space, "space-00");
    assert_eq!(c.2, Some(remote));
    let reconciled = PhiEntity::decode(c.3.as_deref().unwrap()).unwrap();
    assert_eq!(reconciled.unknown, vec![0xa8, 6, 9]);
    let Some(EntityKind::Space(reconciled)) = reconciled.kind else {
        panic!()
    };
    assert_eq!(wire::value(&reconciled.name).str(), "Local newest");
    assert_eq!(wire::value(&reconciled.name).updated_at_ms, 60);
    assert_eq!(reconciled.unknown, vec![0xa0, 6, 7]);
    assert!(c.4.is_none());
    assert_eq!(
        store
            .db
            .query_row("SELECT name FROM spaces", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "Local newest"
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn space_delete_staging_blocks_unsent_edits_but_settles_exact_unknown_receipts() {
    for unknown in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (h, _) = setup(&mut store, &private, &proof, false, 1);
        settle_initial_settings(&mut store, &h, &private);
        let mut exact = None;
        if unknown {
            let a = issue(&mut store, &h, &private, 180);
            exact = Some(a.body().to_vec());
            store.fail_sync_commit(a).unwrap();
        }
        let key = EntityKey::from_payload(&payload("space-00", "", 0)).unwrap();
        let deletion = entity(&key.tag().unwrap(), 3, true, &[]);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"delete-space", false, &[deletion]),
        )
        .unwrap();
        if !unknown {
            assert!(matches!(
                store
                    .prepare_sync_next(
                        store.token(),
                        &h,
                        OperationId::from_bytes([181; 16]),
                        &private
                    )
                    .unwrap(),
                Preparation::NoChange
            ));
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        finish(&mut store, &h, &private, &page(b"restart", false, &[])).unwrap();
        if let Some(exact) = exact {
            let a = issue(&mut store, &h, &private, 181);
            assert_eq!(a.body(), exact);
            let j = retained(&store, 180);
            complete(&mut store, a, &results(&j, 1, 4));
            assert_eq!(retained(&store, 180).status, journal::Status::Processed);
        }
        assert_eq!(
            current(&store, Kind::Space, "space-00").1,
            if unknown { 4 } else { 2 }
        );
        assert!(
            store
                .db
                .query_row(
                    "SELECT pending_tombstone FROM entity_cursors WHERE kind=2",
                    [],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap()
        );
        assert_eq!(store.db.query_row("SELECT count(*) FROM unreadable_arrivals WHERE disposition=7 AND server_version=3",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn pending_space_hide_waits_for_exact_unknown_live_publication_then_uses_its_association() {
    use crate::data::space_deletion::{Decision, Observation, Outcome};
    use phi_core::ids::SpaceUuid;
    for invalid in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (h, _) = setup(&mut store, &private, &proof, false, 1);
        let a = issue(&mut store, &h, &private, 180);
        let exact = a.body().to_vec();
        store.fail_sync_commit(a).unwrap();
        let k = EntityKey::from_payload(&payload("space-00", "", 0)).unwrap();
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"delete", false, &[entity(&k.tag().unwrap(), 3, true, &[])]),
        )
        .unwrap();
        assert!(matches!(
            store.begin_sync_space_hide(
                store.token(),
                &h,
                OperationId::from_bytes([240; 16]),
                SpaceUuid::new("space-00".into()).unwrap(),
                0
            ),
            Err(Error::RecoveryRequired)
        ));
        let a = issue(&mut store, &h, &private, 181);
        assert_eq!(a.body(), exact);
        let j = retained(&store, 180);
        let sent = j.artifact.record().entries[0].snapshot.projection.clone();
        complete(
            &mut store,
            a,
            &results(&j, if invalid { 4 } else { 1 }, if invalid { 0 } else { 4 }),
        );
        assert_eq!(
            current(&store, Kind::Space, "space-00").1,
            if invalid { 0 } else { 4 }
        );
        if !invalid {
            assert_eq!(current(&store, Kind::Space, "space-00").2, sent)
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"receipt-restart", false, &[]),
        )
        .unwrap();
        let r = store
            .begin_sync_space_hide(
                store.token(),
                &h,
                OperationId::from_bytes([240; 16]),
                SpaceUuid::new("space-00".into()).unwrap(),
                0,
            )
            .unwrap();
        let observation = Observation::Present {
            local: r.local().clone(),
            importing: false,
        };
        let Decision::Dispatch(a) = store
            .finish_sync_space_hide_review(r, observation, 0, 1000)
            .unwrap()
        else {
            panic!()
        };
        store
            .finish_sync_space_hide(a, Outcome::Hidden, 0, 2000)
            .unwrap();
        assert_eq!(
            current(&store, Kind::Space, "space-00").1,
            if invalid { 3 } else { 4 }
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT hidden,deleted_at_ms FROM entity_cursors WHERE kind=2",
                    [],
                    |r| Ok((r.get::<_, bool>(0)?, r.get::<_, i64>(1)?))
                )
                .unwrap(),
            (true, 2000)
        );
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"retention-after-receipt", false, &[]),
        )
        .unwrap();
        assert_eq!(
            store
                .sweep_sync_space_retention(
                    store.token(),
                    &h,
                    2001 + phi_core::sync::space_deletion::RETENTION_MS
                )
                .unwrap()
                .purged,
            1
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
