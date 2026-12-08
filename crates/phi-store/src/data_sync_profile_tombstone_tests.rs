use super::*;
fn begin(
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
    let handle = a.handle().clone();
    let mut native = vec![NativeProfile {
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
        native.push(NativeProfile {
            id: local(),
            name: "Work".into(),
            device_only: false,
        });
    }
    store
        .finish_sync_inventory(a, InventoryResult::Observed(native))
        .unwrap();
    handle
}

fn tombstone(id: &str, version: u64) -> Vec<u8> {
    let key = EntityKey::from_payload(&profile(id, "", 0)).unwrap();
    entity(&key.tag().unwrap(), version, true, &[])
}
fn deletion_cursor(store: &Store<'_, '_>, id: &str) -> (i64, bool, bool, Option<i64>, i64) {
    store.db.query_row("SELECT server_version,pending_tombstone,pending_delete,deleted_at_ms,defer_count FROM entity_cursors WHERE kind=6 AND identity=CAST(? AS BLOB)",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap()
}
fn pull(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    entries: &[Vec<u8>],
) {
    let h = begin(store, private, proof);
    finish(store, &h, private, &page(b"remote-delete", false, entries)).unwrap();
    store.end_sync_round(store.token(), &h, 0).unwrap();
}

#[test]
fn peer_tombstone_waits_for_exact_local_native_result_and_never_requests_a_second_delete() {
    for dispatched in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        mapped_ordinary(&mut store, &private, &proof);
        reserve(&mut store);
        if dispatched {
            let a = dispatch(&mut store);
            store
                .finish_profile_deletion_at(a, NativeResult::Unknown, 0, 100)
                .unwrap();
        }
        pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
        assert_eq!(
            deletion_cursor(&store, "ordinary"),
            (2, true, false, None, 0)
        );
        assert!(
            store
                .pending_sync_metadata(store.token(), None)
                .unwrap()
                .is_empty()
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let a = if dispatched {
            let Work::Lookup(a) = store
                .issue_profile_deletion(store.token(), op(), 0)
                .unwrap()
            else {
                panic!("exact lookup")
            };
            a
        } else {
            dispatch(&mut store)
        };
        store
            .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 500)
            .unwrap();
        assert_eq!(
            deletion_cursor(&store, "ordinary"),
            (2, false, false, Some(500), 0)
        );
        let proof = fresh(&mut store, &private);
        pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
        assert_eq!(
            deletion_cursor(&store, "ordinary"),
            (2, false, false, Some(500), 0)
        );
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}

#[test]
fn peer_tombstone_finishes_already_deleted_local_profile_without_publishing_another_tombstone() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    reserve(&mut store);
    let a = dispatch(&mut store);
    store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
        .unwrap();
    pull(&mut store, &private, &proof, &[tombstone("ordinary", 3)]);
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (3, false, false, Some(1000), 0)
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM unmatched_tombstones", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn remote_tombstone_parks_mapped_profile_and_only_a_strictly_newer_live_version_overtakes_it() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    pull(&mut store, &private, &proof, &[tombstone("ordinary", 3)]);
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (3, true, false, None, 0)
    );
    assert!(
        store
            .pending_sync_metadata(store.token(), None)
            .unwrap()
            .is_empty()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    pull(
        &mut store,
        &private,
        &proof,
        &[arrival(2, &profile("ordinary", "Old rename", 2))],
    );
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (3, true, false, None, 0)
    );
    pull(
        &mut store,
        &private,
        &proof,
        &[arrival(4, &profile("ordinary", "New rename", 4))],
    );
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (4, false, false, None, 0)
    );
    assert_eq!(
        store
            .pending_sync_metadata(store.token(), None)
            .unwrap()
            .len(),
        1
    );
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn unmapped_tombstone_is_finalized_only_after_its_identity_is_known_and_preserves_newer_live_arrival()
 {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    pull(&mut store, &private, &proof, &[tombstone("unmapped", 3)]);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM unmatched_tombstones", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    // An older live projection on a later page identifies the retained hash.
    pull(
        &mut store,
        &private,
        &proof,
        &[arrival(2, &profile("unmapped", "Old", 10))],
    );
    assert_eq!(
        deletion_cursor(&store, "unmapped"),
        (3, false, false, Some(1000), 0)
    );
    assert!(
        store
            .pending_sync_metadata(store.token(), None)
            .unwrap()
            .is_empty()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    pull(
        &mut store,
        &private,
        &proof,
        &[arrival(4, &profile("unmapped", "New", 1))],
    );
    assert_eq!(
        deletion_cursor(&store, "unmapped"),
        (4, false, false, None, 0)
    );
    let pending = store.pending_sync_metadata(store.token(), None).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].projection, profile("unmapped", "New", 1));
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn contradictory_remote_deletion_never_authorizes_native_work_and_old_tombstone_cannot_erase_live_cursor()
 {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    pull(
        &mut store,
        &private,
        &proof,
        &[
            tombstone("ordinary", 2),
            arrival(2, &profile("ordinary", "Contradiction", 2)),
        ],
    );
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (1, false, false, None, 0)
    );
    pull(
        &mut store,
        &private,
        &proof,
        &[arrival(4, &profile("ordinary", "Work", 4))],
    );
    pull(&mut store, &private, &proof, &[tombstone("ordinary", 3)]);
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (4, false, false, None, 0)
    );
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn remote_tombstone_marker_cursor_and_matched_proof_rollback_or_commit_together() {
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
        mapped_ordinary(&mut store, &private, &proof);
        let h = begin(&mut store, &private, &proof);
        store.failure = Some(failure);
        assert!(
            finish(
                &mut store,
                &h,
                &private,
                &page(b"remote-delete", false, &[tombstone("ordinary", 2)])
            )
            .is_err()
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let committed = failure == Failure::Commit;
        assert_eq!(
            deletion_cursor(&store, "ordinary"),
            (if committed { 2 } else { 1 }, committed, false, None, 0)
        );
        let matched: i64 = store
            .db
            .query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE disposition=7",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(matched, i64::from(committed));
        assert_eq!(
            store
                .sync_state(store.token())
                .unwrap()
                .unwrap()
                .marker
                .as_deref(),
            Some(if committed {
                b"remote-delete".as_slice()
            } else {
                b"mapped-profile".as_slice()
            })
        );
    }
}

#[test]
fn missing_matched_remote_proof_or_wrong_local_attachment_refuses_mount_without_repair() {
    for sql in [
        "DELETE FROM unreadable_arrivals WHERE disposition=7",
        "UPDATE entity_cursors SET local_claim='Default' WHERE kind=6 AND identity=CAST('ordinary' AS BLOB)",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        mapped_ordinary(&mut store, &private, &proof);
        pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
        store.db.execute(sql, []).unwrap();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err());
    }
}

#[test]
fn old_native_rename_receipt_records_physical_result_without_reopening_tombstoned_metadata() {
    use crate::data::sync::metadata::names;
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"rename",
            false,
            &[arrival(2, &profile("ordinary", "Remote", 2))],
        ),
    )
    .unwrap();
    let operation = OperationId::from_bytes([180; 16]);
    store
        .prepare_sync_profile_name(
            store.token(),
            &h,
            operation,
            phi_core::ids::ProfileUuid::new("ordinary".into()).unwrap(),
        )
        .unwrap();
    let a = store
        .issue_sync_profile_name(store.token(), &h, operation)
        .unwrap();
    drop(a);
    store.end_sync_round(store.token(), &h, 0).unwrap();
    pull(&mut store, &private, &proof, &[tombstone("ordinary", 3)]);
    let a = store
        .lookup_sync_profile_name(store.token(), operation)
        .unwrap();
    store
        .finish_sync_profile_name(
            a,
            names::Outcome::Applied {
                local: local(),
                name: "Remote (2)".into(),
            },
        )
        .unwrap();
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (3, true, false, None, 0)
    );
    assert!(
        store
            .pending_sync_metadata(store.token(), None)
            .unwrap()
            .is_empty()
    );
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn late_equal_version_live_contradiction_preserves_pending_tombstone_but_withdraws_authority() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
    pull(
        &mut store,
        &private,
        &proof,
        &[arrival(2, &profile("ordinary", "Contradiction", 2))],
    );
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (2, true, false, None, 0)
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE disposition=8 AND reason=4",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    pull(
        &mut store,
        &private,
        &proof,
        &[arrival(3, &profile("ordinary", "Work", 3))],
    );
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (3, false, false, None, 0)
    );
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn accepted_tombstone_receipt_resolves_older_arrivals_without_mistaking_retained_payload_for_live_proof()
 {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    reserve(&mut store);
    let a = dispatch(&mut store);
    store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
        .unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"before-delete", false, &[]),
    )
    .unwrap();
    let a = issue(&mut store, &h, &private, 170);
    let j = retained(&store, 170);
    complete(&mut store, a, &results(&j, 1, 5));
    pull(
        &mut store,
        &private,
        &proof,
        &[
            tombstone("ordinary", 3),
            arrival(4, &profile("ordinary", "Old", 20)),
        ],
    );
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (5, false, false, Some(0), 0)
    );
    assert_eq!(store.db.query_row("SELECT count(*) FROM unreadable_arrivals WHERE server_version IN (3,4) AND disposition=2 AND resolved_by_version=5",[],|r|r.get::<_,i64>(0)).unwrap(),2);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM unmatched_tombstones", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn contradictory_server_identity_keeps_original_tombstone_proof_when_envelope_sort_changes() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
    let payload = profile("ordinary", "Contradiction", 2);
    let tag = EntityKey::from_payload(&payload).unwrap().tag().unwrap();
    let cipher =
        phi_core::keys::seal_symmetric(&payload, &SymmetricKey::from_bytes(&[34; 32]).unwrap())
            .unwrap();
    let other = [
        bytes(1, b"a"),
        int(4, 2),
        int(18, 0),
        bytes(21, &bytes(2000, &bytes(1, &cipher))),
        bytes(23, tag.as_bytes()),
    ]
    .concat();
    pull(&mut store, &private, &proof, &[other]);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT server_id FROM unreadable_arrivals WHERE disposition=8",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "a"
    );
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (2, true, false, None, 0)
    );
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn uncertain_live_response_after_remote_tombstone_keeps_receipt_and_current_deletion_state_consistent()
 {
    for code in [1, 2, 4] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        mapped_ordinary(&mut store, &private, &proof);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"owe-live",
                false,
                &[arrival(2, &profile("ordinary", "Old peer", 0))],
            ),
        )
        .unwrap();
        let a = issue(&mut store, &h, &private, 181);
        let j = retained(&store, 181);
        drop(a);
        store.end_sync_round(store.token(), &h, 0).unwrap();
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"remote-delete", false, &[tombstone("ordinary", 3)]),
        )
        .unwrap();
        let a = issue(&mut store, &h, &private, 181);
        complete(&mut store, a, &results(&j, code, 4));
        assert_eq!(
            deletion_cursor(&store, "ordinary"),
            (if code == 1 { 4 } else { 3 }, code != 1, false, None, 0)
        );
        drop(store);
        assert!(
            Store::open(&mut control, &f.path).is_ok(),
            "response {code}"
        );
    }
}

#[test]
fn late_uncertain_initial_create_after_peer_tombstone_rearms_the_exact_local_deletion() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    store
        .commit_lifecycle(|db| {
            db.execute(
                "DELETE FROM unreadable_arrivals WHERE tag_hash=?",
                [EntityKey {
                    kind: Kind::Profile,
                    identity: b"ordinary".to_vec(),
                }
                .tag()
                .unwrap()],
            )?;
            db.execute(
                "DELETE FROM entity_cursors WHERE kind=6 AND identity=CAST('ordinary' AS BLOB)",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let native = || {
        InventoryResult::Observed(vec![
            NativeProfile {
                id: LocalProfileId::new("Default".into()).unwrap(),
                name: "Local".into(),
                device_only: false,
            },
            NativeProfile {
                id: local(),
                name: "Work".into(),
                device_only: false,
            },
        ])
    };
    store
        .request_sync(store.token(), 0, phi_core::sync::schedule::Demand::User)
        .unwrap();
    let a = store
        .begin_sync_round(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    let h = a.handle().clone();
    store.finish_sync_inventory(a, native()).unwrap();
    finish(&mut store, &h, &private, &page(b"initial", false, &[])).unwrap();
    settle_initial_settings(&mut store, &h, &private);
    let p = loop {
        match store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([160; 16]),
                &private,
            )
            .unwrap()
        {
            Preparation::ObserveProfiles(a) => {
                store.finish_sync_profile_inventory(a, native()).unwrap()
            }
            Preparation::Blocked(publish::Block::MetadataPending) => {
                store.materialize_sync_spaces(store.token(), &h, 0).unwrap();
            }
            Preparation::Ready(p) => break p,
            other => panic!("initial request: {other:?}"),
        }
    };
    let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
    let exact = a.body().to_vec();
    assert_eq!(
        retained(&store, 160).artifact.record().entries[0]
            .snapshot
            .base_server_version,
        0
    );
    reserve(&mut store);
    let a = dispatch(&mut store);
    store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
        .unwrap();
    assert_eq!(state(&store), (false, None, 0, None));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"unknown-replay", false, &[tombstone("ordinary", 2)]),
    )
    .unwrap();
    assert_eq!(state(&store), (false, Some(1000), 0, None));
    let a = issue(&mut store, &h, &private, 161);
    assert_eq!(a.body(), exact);
    let j = retained(&store, 160);
    complete(&mut store, a, &results(&j, 1, 3));
    assert_eq!(state(&store), (true, None, 0, None));
    let a = issue(&mut store, &h, &private, 162);
    let j = retained(&store, 162);
    assert!(j.artifact.record().entries[0].snapshot.deleted);
    complete(&mut store, a, &results(&j, 1, 4));
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn deletion_does_not_wait_for_an_undispatched_obsolete_rename_but_unknown_rename_must_settle() {
    use crate::data::sync::metadata::names;
    for dispatched in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        mapped_ordinary(&mut store, &private, &proof);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"rename",
                false,
                &[arrival(2, &profile("ordinary", "Remote", 2))],
            ),
        )
        .unwrap();
        let operation = OperationId::from_bytes([180; 16]);
        store
            .prepare_sync_profile_name(
                store.token(),
                &h,
                operation,
                phi_core::ids::ProfileUuid::new("ordinary".into()).unwrap(),
            )
            .unwrap();
        if dispatched {
            drop(
                store
                    .issue_sync_profile_name(store.token(), &h, operation)
                    .unwrap(),
            );
        }
        store.end_sync_round(store.token(), &h, 0).unwrap();
        pull(&mut store, &private, &proof, &[tombstone("ordinary", 3)]);
        if dispatched {
            assert!(
                store
                    .request_local_profile_deletion(store.token(), op(), &local(), 0)
                    .is_err()
            );
            let a = store
                .lookup_sync_profile_name(store.token(), operation)
                .unwrap();
            store
                .finish_sync_profile_name(a, names::Outcome::Refused)
                .unwrap();
        }
        reserve(&mut store);
        let a = dispatch(&mut store);
        store
            .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 1000)
            .unwrap();
        let h = begin(&mut store, &private, &proof);
        finish(&mut store, &h, &private, &page(b"after-delete", false, &[])).unwrap();
        assert!(
            store
                .issue_sync_profile_name(store.token(), &h, operation)
                .is_err()
        );
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}

#[test]
fn a_late_older_tombstone_cannot_replace_newer_pending_or_final_remote_deletion_proof() {
    for mapped in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let id = if mapped {
            mapped_ordinary(&mut store, &private, &proof);
            "ordinary"
        } else {
            pull(
                &mut store,
                &private,
                &proof,
                &[arrival(1, &profile("remote", "Remote", 1))],
            );
            "remote"
        };
        pull(&mut store, &private, &proof, &[tombstone(id, 5)]);
        let key = EntityKey::from_payload(&profile(id, "", 0)).unwrap();
        let tag = key.tag().unwrap();
        let old = [
            bytes(1, b"older-server"),
            int(4, 3),
            int(18, 1),
            bytes(23, tag.as_bytes()),
        ]
        .concat();
        pull(&mut store, &private, &proof, &[old]);
        assert_eq!(
            deletion_cursor(&store, id),
            (5, mapped, false, if mapped { None } else { Some(1000) }, 0)
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT server_id FROM entity_cursors WHERE kind=6 AND identity=?",
                    [key.identity],
                    |r| r.get::<_, String>(0)
                )
                .unwrap(),
            format!("server-{tag}")
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM unmatched_tombstones", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}

#[test]
fn a_newer_contradiction_quarantines_work_without_erasing_the_previous_matched_tombstone_history() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
    pull(
        &mut store,
        &private,
        &proof,
        &[
            tombstone("ordinary", 3),
            arrival(3, &profile("ordinary", "Conflict", 3)),
        ],
    );
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (2, true, false, None, 0)
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    pull(
        &mut store,
        &private,
        &proof,
        &[arrival(4, &profile("ordinary", "Work", 4))],
    );
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (4, false, false, None, 0)
    );
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[path = "data_sync_profile_tombstone_retention_tests.rs"]
mod retention_tests;

#[path = "data_sync_profile_incarnation_tests.rs"]
mod incarnation_tests;

#[path = "data_sync_profile_remote_deletion_tests.rs"]
mod remote_deletion_tests;
