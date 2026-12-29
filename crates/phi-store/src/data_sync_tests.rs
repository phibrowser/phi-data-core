use super::*;
use crate::data::{
    pairing_review::{InventoryResult, NativeProfile},
    registration::DeviceAuthorization,
    sync::{HttpResponse, ReceivedAt},
};
use phi_core::{
    keys::{DevicePrivateKey, SymmetricKey, profiles},
    sync::round,
};

#[path = "data_sync_accept_d3_tests.rs"]
mod accept_d3;
#[path = "data_sync_accept_g15_tests.rs"]
mod accept_g15;
#[path = "data_sync_accept_g1_f2_tests.rs"]
mod accept_g1_f2;
#[path = "data_sync_accept_g3_tests.rs"]
mod accept_g3;
#[path = "data_sync_accept_p1_replica_tests.rs"]
mod accept_p1;
#[path = "data_sync_accept_p3_order_tests.rs"]
mod accept_p3;
#[path = "data_sync_acceptance_tests.rs"]
mod acceptance;
#[path = "data_sync_profile_backfill_tests.rs"]
mod backfill_tests;
#[path = "data_sync_bookmark_cloning_replica_tests.rs"]
mod bookmark_cloning_replica;
#[path = "data_sync_bookmark_import_replica_tests.rs"]
mod bookmark_import_replica;
#[path = "data_sync_bookmark_replica_tests.rs"]
mod bookmark_replica_tests;
#[path = "data_sync_bookmark_tests.rs"]
mod bookmark_tests;
#[path = "data_sync_cov2_p4_reopen_tests.rs"]
mod cov2_p4_reopen;
#[path = "data_sync_cov2_space_deferral_tests.rs"]
mod cov2_space_deferral;
#[path = "data_sync_cov2_space_rank_tests.rs"]
mod cov2_space_rank;
#[path = "data_sync_cov_native_outcome_tests.rs"]
mod cov_native_outcomes;
#[path = "data_sync_cov_p4_conflict_tests.rs"]
mod cov_p4_conflict;
#[path = "data_sync_cov_profile_tests.rs"]
mod cov_profiles;
#[path = "data_sync_cov_rank_retry_tests.rs"]
mod cov_rank_retry;
#[path = "data_device_only_pairing_tests.rs"]
mod device_only_pairing;
#[path = "data_sync_profile_discovery_tests.rs"]
mod discovery_tests;
#[path = "data_sync_folder_bookmarks_replica_tests.rs"]
mod folder_bookmarks_replica;
#[path = "data_sync_follow_up_tests.rs"]
mod follow_up_tests;
#[path = "data_sync_guest_transfer_replica_tests.rs"]
mod guest_transfer_replica;
#[path = "data_imported_enrollment_tests.rs"]
mod imported_enrollment_tests;
#[path = "data_sync_journal_tests.rs"]
mod journal_tests;
#[path = "data_sync_late_converted_tests.rs"]
mod late_converted;
#[path = "data_sync_legacy_baseline_tests.rs"]
mod legacy_baselines;
#[path = "data_sync_local_replace_tests.rs"]
mod local_replace_tests;
#[path = "data_sync_m4_replica_tests.rs"]
mod m4_replicas;
#[path = "data_sync_metadata_tests.rs"]
mod metadata_tests;
#[path = "data_sync_pin_conversion_replica_tests.rs"]
mod pin_conversion_replica;
#[path = "data_sync_pin_import_replica_tests.rs"]
mod pin_import_replica;
#[path = "data_sync_pin_scope_replica_tests.rs"]
mod pin_scope_replicas;
#[path = "data_sync_pin_tests.rs"]
pub(in crate::data::tests) mod pin_tests;
#[path = "data_pairing_preview_count_tests.rs"]
mod preview_count_tests;
#[path = "data_sync_profile_reconcile_replica_tests.rs"]
mod profile_reconcile_replicas;
#[path = "data_sync_replica_harness.rs"]
mod replica_harness;
#[path = "data_sync_reset_replica_tests.rs"]
mod reset_replicas;
#[path = "data_sync_rules_tests.rs"]
mod rule_tests;
#[path = "data_sync_schedule_tests.rs"]
mod schedule_tests;
#[path = "data_sync_settings_tests.rs"]
mod settings_tests;
#[path = "data_sync_startup_tests.rs"]
mod startup_tests;
#[path = "data_sync_stream_tests.rs"]
mod stream_tests;

/// Removes the bookmark root that the landing of a Space made for `space`
/// (finding 2 of the replica witnesses, 2026-11-23), for a fixture that
/// writes its own root of that Space. The landed root has no children yet.
pub(super) fn drop_landed_root(db: &Connection, space: &str) -> Result<(), Error> {
    let root: Option<String> = db
        .query_row(
            "SELECT root_id FROM bookmark_roots WHERE space_ref_kind=1 AND space_ref_id=?",
            [space],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(root) = root {
        assert!(!db.query_row(
            "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE parent_id=?)",
            [&root],
            |r| r.get::<_, bool>(0)
        )?);
        db.execute("DELETE FROM bookmark_roots WHERE root_id=?", [&root])?;
        db.execute("DELETE FROM tab_rows WHERE local_id=?", [&root])?;
    }
    Ok(())
}

fn domain() -> OperationId {
    OperationId::from_bytes([21; 16])
}
pub(super) fn paired(store: &mut Store<'_, '_>) -> (DevicePrivateKey, DeviceAuthorization) {
    let private = pairing_completion_tests::prepared(store);
    store
        .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
        .unwrap();
    let proof = fresh(store, &private);
    (private, proof)
}
/// The store's live (unretired) lifecycle operation of `kind`, if any. After a
/// last-device reset and a new bootstrap, the live bootstrap, registration and
/// Phi domain-key operations are new IDs; before it they are the fixed ones.
pub(super) fn live_operation(store: &Store<'_, '_>, kind: i64) -> Option<OperationId> {
    store
        .db
        .query_row(
            "SELECT operation_uuid FROM lifecycle_journals WHERE kind=? AND stage<>100 ORDER BY enrollment_epoch DESC LIMIT 1",
            [kind],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()
        .unwrap()
        .map(|id| OperationId::from_bytes(id.try_into().unwrap()))
}
pub(super) fn current_domain(store: &Store<'_, '_>) -> OperationId {
    live_operation(store, 6).unwrap_or_else(domain)
}
pub(super) fn fresh(store: &mut Store<'_, '_>, private: &DevicePrivateKey) -> DeviceAuthorization {
    let bootstrap = live_operation(store, 1).unwrap_or_else(registration_tests::bootstrap);
    let registration =
        live_operation(store, 2).unwrap_or_else(|| OperationId::from_bytes([191; 16]));
    let draft = store
        .inspect_bootstrap(store.token(), bootstrap)
        .unwrap()
        .unwrap()
        .draft;
    let (proof, ark) = registration_tests::authorize_at(store, &draft, private, registration);
    let domain = current_domain(store);
    let body = profiles::seal(
        &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
        "phi",
        None,
        &ark,
    )
    .unwrap();
    let a = store.issue_key_read(store.token(), domain, &proof).unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&body), private)
        .unwrap();
    proof
}
pub(super) fn begin(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> sync::Handle {
    let now = store.sync_session.observed_time();
    store
        .request_sync(store.token(), now, phi_core::sync::schedule::Demand::User)
        .unwrap();
    let inventory = store
        .begin_sync_round(store.token(), domain(), proof, private, now)
        .unwrap();
    let handle = inventory.handle().clone();
    store
        .finish_sync_inventory(
            inventory,
            InventoryResult::Observed(vec![NativeProfile {
                id: LocalProfileId::new("Default".into()).unwrap(),
                name: "Local".into(),
                device_only: false,
            }]),
        )
        .unwrap();
    handle
}
fn varint(mut n: u64) -> Vec<u8> {
    let mut b = Vec::new();
    while n >= 128 {
        b.push(n as u8 | 128);
        n >>= 7;
    }
    b.push(n as u8);
    b
}
pub(super) fn int(n: u64, v: u64) -> Vec<u8> {
    [varint(n << 3), varint(v)].concat()
}
pub(super) fn bytes(n: u64, v: &[u8]) -> Vec<u8> {
    [varint(n << 3 | 2), varint(v.len() as u64), v.to_vec()].concat()
}
pub(super) fn entity(tag: &str, version: u64, deleted: bool, payload: &[u8]) -> Vec<u8> {
    [
        bytes(1, format!("server-{tag}").as_bytes()),
        int(4, version),
        int(18, u64::from(deleted)),
        bytes(21, &bytes(2000, &bytes(1, payload))),
        bytes(23, tag.as_bytes()),
    ]
    .concat()
}
pub(super) fn page(marker: &[u8], more: bool, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut updates: Vec<u8> = entries.iter().flat_map(|e| bytes(1, e)).collect();
    updates.extend(int(4, u64::from(more)));
    updates.extend(bytes(5, &[int(1, 2000), bytes(2, marker)].concat()));
    [bytes(2, &updates), bytes(6, b"birthday")].concat()
}
pub(super) fn finish(
    store: &mut Store<'_, '_>,
    handle: &sync::Handle,
    private: &DevicePrivateKey,
    body: &[u8],
) -> Result<sync::Progress, Error> {
    let monotonic_ms = store.sync_session.observed_time();
    let a = store.issue_sync_pull(store.token(), handle)?;
    store.finish_sync_pull(
        a,
        HttpResponse {
            headers: &[],
            received: ReceivedAt {
                wall_ms: 1000,
                monotonic_ms,
            },
            status: 200,
            body,
        },
        private,
    )
}

#[test]
fn durable_empty_drain_remount_requires_fresh_authorization_inventory_and_pull() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let handle = begin(&mut store, &private, &proof);
    let before = f.scan();
    assert_eq!(
        finish(
            &mut store,
            &handle,
            &private,
            &page(b"opaque\0marker", false, &[])
        )
        .unwrap(),
        sync::Progress::Drained { held_arrivals: 0 }
    );
    let state = store.sync_state(store.token()).unwrap().unwrap();
    assert_eq!(state.marker, Some(b"opaque\0marker".to_vec()));
    assert!(state.full_replay_complete);
    assert!(!state.replay_in_progress);
    assert!(f.scan().storage_commit_sequence() > before.storage_commit_sequence());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(store.sync_state(store.token()).unwrap().unwrap(), state);
    assert!(
        store
            .begin_sync_round(store.token(), domain(), &proof, &private, 0)
            .is_err()
    );
    let proof = fresh(&mut store, &private);
    let handle = begin(&mut store, &private, &proof);
    let request = store.issue_sync_pull(store.token(), &handle).unwrap();
    assert_eq!(
        request.body(),
        phi_core::wire::updates::request(b"opaque\0marker", "birthday").unwrap()
    );
    store.fail_sync_pull(request).unwrap();
    assert_eq!(store.sync_state(store.token()).unwrap().unwrap(), state);
}

#[test]
fn page_evidence_marker_and_replay_are_atomic_at_every_sql_boundary() {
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
        let handle = begin(&mut store, &private, &proof);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            finish(
                &mut store,
                &handle,
                &private,
                &page(b"next", false, &[entity("held", 1, false, b"bad")])
            )
            .is_err()
        );
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before);
        } else {
            assert!(store.fenced);
            assert_ne!(f.scan(), before);
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let state = store.sync_state(store.token()).unwrap().unwrap();
        assert_eq!(state.marker.is_some(), failure == Failure::Commit);
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM unreadable_arrivals", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            i64::from(failure == Failure::Commit)
        );
    }
}

#[test]
fn unreadable_versions_equal_version_contradictions_and_newer_tombstones_survive_reopen() {
    for reverse in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let handle = begin(&mut store, &private, &proof);
        let mut entries = vec![
            entity("x", 1, false, b"unreadable"),
            entity("x", 2, true, b""),
            entity("y", 7, false, b"one"),
            entity("y", 7, false, b"two"),
            entity("z", 3, false, b"live"),
            entity("z", 3, true, b""),
        ];
        if reverse {
            entries.reverse();
        }
        assert_eq!(
            finish(
                &mut store,
                &handle,
                &private,
                &page(b"next", false, &entries)
            )
            .unwrap(),
            sync::Progress::Drained { held_arrivals: 2 }
        );
        assert_eq!(store.db.query_row("SELECT disposition FROM unreadable_arrivals WHERE tag_hash='x' AND server_version=1",[],|r|r.get::<_,i64>(0)).unwrap(),2);
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM unreadable_arrivals WHERE reason=4",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            2
        );
        let originals: Vec<Vec<u8>> = store
            .db
            .prepare("SELECT envelope FROM unreadable_arrivals")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for raw in &entries {
            assert!(
                originals
                    .iter()
                    .any(|b| b.windows(raw.len()).any(|w| w == raw))
            );
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert!(
            store
                .sync_state(store.token())
                .unwrap()
                .unwrap()
                .full_replay_complete
        );
    }
}

#[test]
fn security_and_failed_inventory_never_advance_the_marker() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let a = store
        .begin_sync_round(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    assert_eq!(
        store.finish_sync_inventory(a, InventoryResult::Unavailable),
        Err(Error::SyncGate(round::Gate::AwaitingProfiles))
    );
    store
        .request_sync(store.token(), 0, phi_core::sync::schedule::Demand::User)
        .unwrap();
    let a = store
        .begin_sync_round(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    assert_eq!(
        store.finish_sync_inventory(a, InventoryResult::Observed(vec![])),
        Err(Error::SyncGate(round::Gate::MappingPaused))
    );
    let handle = begin(&mut store, &private, &proof);
    let a = store.issue_sync_pull(store.token(), &handle).unwrap();
    store
        .issue_device_status(store.token(), OperationId::from_bytes([191; 16]))
        .unwrap();
    let before = f.scan();
    assert!(
        store
            .finish_sync_pull(
                a,
                HttpResponse {
                    headers: &[],
                    received: ReceivedAt {
                        wall_ms: 0,
                        monotonic_ms: 0
                    },
                    status: 200,
                    body: &page(b"unsafe", false, &[])
                },
                &private
            )
            .is_err()
    );
    assert_eq!(f.scan(), before);
}

#[test]
fn observed_reset_blocks_retry_before_its_fallible_persistence_and_keeps_all_data() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let handle = begin(&mut store, &private, &proof);
    let a = store.issue_sync_pull(store.token(), &handle).unwrap();
    let before = f.scan();
    store.failure = Some(Failure::Row);
    assert!(
        store
            .finish_sync_pull(
                a,
                HttpResponse {
                    headers: &[],
                    received: ReceivedAt {
                        wall_ms: 0,
                        monotonic_ms: 0
                    },
                    status: 200,
                    body: &int(4, 2)
                },
                &private
            )
            .is_err()
    );
    assert_eq!(f.scan(), before);
    store.failure = None;
    assert!(
        store
            .begin_sync_round(store.token(), domain(), &proof, &private, 0)
            .is_err()
    );
    store.persist_sync_reconfiguration(store.token()).unwrap();
    assert_eq!(title(&store.db), "é");
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .sync_state(store.token())
            .unwrap()
            .unwrap()
            .reconfiguration_required
    );
    assert!(
        store
            .begin_sync_round(store.token(), domain(), &proof, &private, 0)
            .is_err()
    );
}

#[test]
fn authorization_or_domain_refresh_retires_an_abandoned_pull_before_failed_writes() {
    for domain_refresh in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = begin(&mut store, &private, &proof);
        let late = store.issue_sync_pull(store.token(), &h).unwrap();
        let before = f.scan();
        store.failure = Some(Failure::Row);
        if domain_refresh {
            assert!(
                store
                    .issue_key_read(store.token(), domain(), &proof)
                    .is_err()
            );
        } else {
            assert!(
                store
                    .issue_device_status(store.token(), OperationId::from_bytes([191; 16]))
                    .is_err()
            );
        }
        store.failure = None;
        assert_eq!(f.scan(), before);
        // No old callback is needed to release the old round's slot.
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        assert!(
            store
                .finish_sync_pull(
                    late,
                    HttpResponse {
                        headers: &[],
                        received: ReceivedAt {
                            wall_ms: 0,
                            monotonic_ms: 0
                        },
                        status: 200,
                        body: &page(b"late", false, &[])
                    },
                    &private
                )
                .is_err()
        );
        assert_eq!(f.scan(), before);
        finish(&mut store, &h, &private, &page(b"new", false, &[])).unwrap();
    }
}

#[test]
fn malformed_quarantine_and_runtime_state_refuse_mount_without_repair() {
    for sql in [
        "UPDATE unreadable_arrivals SET envelope=x'00'",
        "UPDATE unreadable_arrivals SET reason=99",
        "UPDATE unreadable_arrivals SET disposition=2",
        "DELETE FROM kind_sync_state WHERE kind=6",
        "UPDATE sync_state SET replay_in_progress=1",
        "DELETE FROM unreadable_arrivals WHERE reason=5",
    ] {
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
                b"next",
                false,
                &[
                    entity("held", 1, false, b"bad"),
                    entity("gone", 2, true, b""),
                ],
            ),
        )
        .unwrap();
        store
            .commit_lifecycle(|db| {
                db.execute(sql, [])?;
                Ok(())
            })
            .unwrap();
        let before = f.scan();
        drop(store);
        let error = Store::open(&mut control, &f.path).err().expect(sql);
        if sql.starts_with("DELETE FROM unreadable_arrivals") {
            assert_eq!(error, Error::InvalidData);
        }
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn cleanup_retires_page_evidence_atomically_and_late_pull_cannot_restore_it() {
    for fail in [true, false] {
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
                b"next",
                false,
                &[
                    entity("held", 1, false, b"bad"),
                    entity("deleted", 2, true, b""),
                ],
            ),
        )
        .unwrap();
        let h = begin(&mut store, &private, &proof);
        let late = store.issue_sync_pull(store.token(), &h).unwrap();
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
        let before = f.scan();
        if fail {
            store.failure = Some(Failure::CleanupStage(1));
            assert!(store.retire_local_sync_metadata(store.token(), op).is_err());
            assert_eq!(f.scan(), before);
            store.failure = None;
            cleanup_tests::quiesce(&mut store, op);
        }
        store.retire_local_sync_metadata(store.token(), op).unwrap();
        for table in [
            "sync_state",
            "kind_sync_state",
            "unreadable_arrivals",
            "unmatched_tombstones",
        ] {
            assert_eq!(
                store
                    .db
                    .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                        .get::<_, i64>(0))
                    .unwrap(),
                0
            );
        }
        let after = f.scan();
        assert!(
            store
                .finish_sync_pull(
                    late,
                    HttpResponse {
                        headers: &[],
                        received: ReceivedAt {
                            wall_ms: 1001,
                            monotonic_ms: 0
                        },
                        status: 200,
                        body: &page(b"late", false, &[])
                    },
                    &private
                )
                .is_err()
        );
        assert_eq!(f.scan(), after);
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(title(&store.db), "é");
        assert!(store.sync_state(store.token()).unwrap().is_none());
    }
}

#[test]
fn page_budget_never_becomes_a_drain_and_partial_replay_survives_restart() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    for n in 0..64 {
        let progress = finish(&mut store, &h, &private, &page(&[n], true, &[])).unwrap();
        assert_eq!(
            progress,
            if n == 63 {
                sync::Progress::PageBudget
            } else {
                sync::Progress::More
            }
        );
    }
    let state = store.sync_state(store.token()).unwrap().unwrap();
    assert!(state.replay_in_progress);
    assert!(!state.full_replay_complete);
    assert!(store.issue_sync_pull(store.token(), &h).is_err());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"done", false, &[])).unwrap();
    assert!(
        store
            .sync_state(store.token())
            .unwrap()
            .unwrap()
            .full_replay_complete
    );
}
