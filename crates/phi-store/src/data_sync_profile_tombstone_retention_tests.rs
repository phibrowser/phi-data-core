use super::*;
use phi_core::sync::profile_deletion::RETENTION_MS;

fn retention_round(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> sync::Handle {
    let h = begin(store, private, proof);
    finish(store, &h, private, &page(b"retention", false, &[])).unwrap();
    h
}
fn purged(store: &Store<'_, '_>, id: &str) -> (Option<i64>, Option<i64>, bool, bool, i64) {
    store.db.query_row("SELECT deleted_at_ms,purged_at_ms,server_payload IS NULL,reconciled_payload IS NULL,server_version FROM entity_cursors WHERE kind=6 AND identity=CAST(? AS BLOB)",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap()
}

#[test]
fn profile_retention_uses_strict_wall_time_and_preserves_identity_raw_proof_and_receipts() {
    for local_deletion in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let id = if local_deletion {
            mapped_ordinary(&mut store, &private, &proof);
            reserve(&mut store);
            let a = dispatch(&mut store);
            store
                .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 1000)
                .unwrap();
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
        pull(&mut store, &private, &proof, &[tombstone(id, 2)]);
        let h = retention_round(&mut store, &private, &proof);
        let at_boundary = store
            .sweep_sync_profile_retention(store.token(), &h, 1000 + RETENTION_MS)
            .unwrap();
        assert_eq!(at_boundary.purged, 0);
        assert_eq!(purged(&store, id).1, None);
        store.end_sync_round(store.token(), &h, 0).unwrap();
        let h = retention_round(&mut store, &private, &proof);
        let after = store
            .sweep_sync_profile_retention(store.token(), &h, 1001 + RETENTION_MS)
            .unwrap();
        assert_eq!(after.purged, 1);
        assert!(!after.more);
        assert_eq!(
            purged(&store, id),
            (Some(1000), Some(1001 + RETENTION_MS), true, true, 2)
        );
        assert_eq!(
            store
                .sweep_sync_profile_retention(store.token(), &h, 2000 + RETENTION_MS)
                .unwrap()
                .examined,
            0
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(purged(&store, id).1, Some(1001 + RETENTION_MS));
        if local_deletion {
            assert!(
                store
                    .db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=13 AND stage=3)",
                        [],
                        |r| r.get::<_, bool>(0)
                    )
                    .unwrap()
            );
        }
    }
}

#[test]
fn retention_keeps_pending_native_and_unpublished_tombstone_work_despite_elapsed_time() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
    let h = retention_round(&mut store, &private, &proof);
    assert_eq!(
        store
            .sweep_sync_profile_retention(store.token(), &h, i64::MAX)
            .unwrap()
            .purged,
        0
    );
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (2, true, false, None, 0)
    );
    store.end_sync_round(store.token(), &h, 0).unwrap();
    // The same bound native object remains unknown; retention cannot turn that
    // uncertainty into an absent physical incarnation.
    reserve(&mut store);
    let a = dispatch(&mut store);
    store
        .finish_profile_deletion_at(a, NativeResult::Unknown, 0, 1000)
        .unwrap();
    let h = retention_round(&mut store, &private, &proof);
    assert_eq!(
        store
            .sweep_sync_profile_retention(store.token(), &h, i64::MAX)
            .unwrap()
            .purged,
        0
    );
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn profile_retention_continuation_is_bounded_and_restarts_without_skipping_remaining_rows() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let lives = (0..30)
        .map(|n| arrival(1, &profile(&format!("remote-{n:02}"), "Remote", 1)))
        .collect::<Vec<_>>();
    pull(&mut store, &private, &proof, &lives);
    let tombstones = (0..30)
        .map(|n| tombstone(&format!("remote-{n:02}"), 2))
        .collect::<Vec<_>>();
    pull(&mut store, &private, &proof, &tombstones);
    let h = retention_round(&mut store, &private, &proof);
    let first = store
        .sweep_sync_profile_retention(store.token(), &h, 1001 + RETENTION_MS)
        .unwrap();
    assert_eq!((first.examined, first.purged, first.more), (25, 25, true));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = retention_round(&mut store, &private, &proof);
    let remaining = store
        .sweep_sync_profile_retention(store.token(), &h, 1001 + RETENTION_MS)
        .unwrap();
    assert_eq!(
        (remaining.examined, remaining.purged, remaining.more),
        (5, 5, false)
    );
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn profile_retention_faults_preserve_whole_cursor_proof_and_resume_with_fresh_round_authority() {
    for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        pull(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &profile("remote", "Remote", 1))],
        );
        pull(&mut store, &private, &proof, &[tombstone("remote", 2)]);
        let h = retention_round(&mut store, &private, &proof);
        store.failure = Some(failure);
        assert!(
            store
                .sweep_sync_profile_retention(store.token(), &h, 1001 + RETENTION_MS)
                .is_err()
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            purged(&store, "remote").1.is_some(),
            failure == Failure::Commit
        );
        assert!(
            store
                .sweep_sync_profile_retention(store.token(), &h, 1001 + RETENTION_MS)
                .is_err()
        );
        let proof = fresh(&mut store, &private);
        let h = retention_round(&mut store, &private, &proof);
        store
            .sweep_sync_profile_retention(store.token(), &h, 1001 + RETENTION_MS)
            .unwrap();
        assert_eq!(purged(&store, "remote").1, Some(1001 + RETENTION_MS));
    }
}

#[test]
fn purged_unmapped_profile_can_accept_newer_live_data_without_old_metadata_or_implicit_native_creation()
 {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    pull(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &profile("remote", "Old", 100))],
    );
    pull(&mut store, &private, &proof, &[tombstone("remote", 2)]);
    let h = retention_round(&mut store, &private, &proof);
    store
        .sweep_sync_profile_retention(store.token(), &h, 1001 + RETENTION_MS)
        .unwrap();
    store.end_sync_round(store.token(), &h, 0).unwrap();
    let before: i64 = store
        .db
        .query_row("SELECT count(*) FROM profiles", [], |r| r.get(0))
        .unwrap();
    pull(
        &mut store,
        &private,
        &proof,
        &[arrival(3, &profile("remote", "New", 1))],
    );
    assert_eq!(purged(&store, "remote"), (None, None, false, true, 3));
    assert_eq!(
        store.pending_sync_metadata(store.token(), None).unwrap()[0].projection,
        profile("remote", "New", 1)
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM profiles", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        before
    );
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn purged_deleted_before_publication_guard_still_tombstones_a_peers_later_create() {
    for invalid in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        mapped_ordinary(&mut store, &private, &proof);
        store
        .commit_lifecycle(|db| {
            db.execute(
                "DELETE FROM unreadable_arrivals WHERE inferred_kind=6 AND tag_hash=?",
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
            db.execute("UPDATE sync_state SET marker=NULL,replay_in_progress=1,full_replay_complete=0,replay_generation=replay_generation+1",[])?;
            db.execute("UPDATE kind_sync_state SET replay_required=1,replayed_for_empty=0",[])?;
            Ok(())
        })
        .unwrap();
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
        finish(&mut store, &h, &private, &page(b"absent-full", false, &[])).unwrap();
        assert_eq!(state(&store).1, Some(1000));
        let swept = store
            .sweep_sync_profile_retention(store.token(), &h, 1001 + RETENTION_MS)
            .unwrap();
        assert_eq!(swept.purged, 1);
        assert_eq!(purged(&store, "ordinary").1, Some(1001 + RETENTION_MS));
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);

        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"first-peer",
                false,
                &[arrival(1, &profile("ordinary", "Peer", 1))],
            ),
        )
        .unwrap();
        assert!(state(&store).0);
        let a = issue(&mut store, &h, &private, 160);
        let j = retained(&store, 160);
        assert!(j.artifact.record().entries[0].snapshot.deleted);
        if invalid {
            complete(&mut store, a, &results(&j, 4, 0));
            assert_eq!(state(&store).2, 1);
            for index in 1..3 {
                let h = begin(&mut store, &private, &proof);
                finish(
                    &mut store,
                    &h,
                    &private,
                    &page(b"retry-beforepublish", false, &[]),
                )
                .unwrap();
                let a = issue(&mut store, &h, &private, 160 + index);
                let j = retained(&store, 160 + index);
                complete(&mut store, a, &results(&j, 4, 0));
            }
            assert!(!state(&store).0);
            assert_eq!(state(&store).2, 3);
        } else {
            complete(&mut store, a, &results(&j, 1, 2));
        }
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}

#[test]
fn retention_does_not_discard_an_uncertain_initial_create_even_after_the_peer_tombstone_ages() {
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
    assert_eq!(
        store
            .sweep_sync_profile_retention(store.token(), &h, i64::MAX)
            .unwrap()
            .purged,
        0
    );
    assert_eq!(purged(&store, "ordinary").1, None);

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
fn malformed_retention_timestamp_or_restored_payload_refuses_mount_without_erasing_evidence() {
    for sql in [
        "UPDATE entity_cursors SET deleted_at_ms=-1,purged_at_ms=NULL WHERE purged_at_ms IS NOT NULL",
        "UPDATE entity_cursors SET purged_at_ms=deleted_at_ms WHERE purged_at_ms IS NOT NULL",
        "UPDATE entity_cursors SET pending_delete=1 WHERE purged_at_ms IS NOT NULL",
        "UPDATE entity_cursors SET reconciled_payload=X'01',reconciled_provenance=3 WHERE purged_at_ms IS NOT NULL",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        pull(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &profile("remote", "Remote", 1))],
        );
        pull(&mut store, &private, &proof, &[tombstone("remote", 2)]);
        let h = retention_round(&mut store, &private, &proof);
        store
            .sweep_sync_profile_retention(store.token(), &h, 1001 + RETENTION_MS)
            .unwrap();
        store.db.execute(sql, []).unwrap();
        drop(store);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err());
        assert_eq!(f.scan(), before);
    }
    // A purge marker on an otherwise valid live cursor must not bypass the
    // tombstone validator just because no deleted/pending flag is set.
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    pull(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &profile("remote", "Remote", 1))],
    );
    store.db.execute("UPDATE entity_cursors SET purged_at_ms=? WHERE kind=6 AND identity=CAST('remote' AS BLOB)",[1001+RETENTION_MS]).unwrap();
    drop(store);
    let before = f.scan();
    assert!(Store::open(&mut control, &f.path).is_err());
    assert_eq!(f.scan(), before);
}
