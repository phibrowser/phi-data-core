//! Permanent Space removal retains Pin history without reactivating cached input.
use super::super::orphan_tests::{hide, owned, space, space_scope};
use super::*;
use phi_core::{sync::prepared::EntityKey, sync::space_deletion::RETENTION_MS};

fn hide_owner(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> sync::Handle {
    let h = begin(store, private, proof);
    hide(store, &h, private);
    h
}
fn purge(store: &mut Store<'_, '_>, h: &sync::Handle) {
    assert_eq!(
        store
            .sweep_sync_space_retention(store.token(), h, 1001 + RETENTION_MS)
            .unwrap()
            .purged,
        1
    );
}
fn absent(store: &Store<'_, '_>, key: &EntityKey) {
    assert!(
        !store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=?)",
                [&key.identity],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
}

fn row_owner(store: &Store<'_, '_>, key: &EntityKey) -> (LocalTabId, phi_core::pins::Owner) {
    let (id,profile,kind,space):(String,String,i64,Option<String>)=store.db.query_row("SELECT t.local_id,t.profile_id,t.space_ref_kind,t.space_id FROM tab_rows t JOIN entity_cursors c ON c.local_claim=t.local_id WHERE c.kind=4 AND c.identity=?",[&key.identity],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
    (
        LocalTabId::new(id).unwrap(),
        phi_core::pins::Owner::Space {
            profile: LocalProfileId::new(profile).unwrap(),
            space: if kind == 0 {
                SpaceRef::Default
            } else {
                SpaceRef::Space(LocalSpaceId::new(space.unwrap()).unwrap())
            },
        },
    )
}
fn change(store: &mut Store<'_, '_>, key: &EntityKey, operation: u8, remove: bool) {
    let (id, owner) = row_owner(store, key);
    let generation = phi_core::ids::Generation::new(0).unwrap();
    let command = if remove {
        Command::DeletePin(phi_core::pins::Delete {
            only_this_pane: false,
            id,
            owner,
            scope_generation: generation,
        })
    } else {
        Command::EditPin(phi_core::pins::Edit {
            id,
            owner,
            scope_generation: generation,
            title: Some(format!("owner edit {operation}")),
            url: None,
        })
    };
    let r = Request {
        store: store.token().store,
        operation: OperationId::from_bytes([operation; 16]),
        expected_revision: None,
        command,
    };
    assert!(matches!(
        store.execute_at(store.token(), &r, date()).unwrap(),
        Outcome::Changed(_)
    ));
}

fn prepare_pins(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
) -> (publish::Prepared, journal::Journal) {
    for operation in 210..225 {
        let p = match store
            .prepare_sync_next(
                store.token(),
                h,
                OperationId::from_bytes([operation; 16]),
                private,
            )
            .unwrap()
        {
            Preparation::Ready(p) => p,
            Preparation::Blocked(publish::Block::MetadataPending) => continue,
            other => panic!("prepare owned Pins: {other:?}"),
        };
        let batch: Vec<u8> = store
            .db
            .query_row(
                "SELECT batch_uuid FROM prepared_batches WHERE status=0",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let j = journal::read(&store.db, BatchId::from_bytes(batch.try_into().unwrap()))
            .unwrap()
            .unwrap();
        if j.artifact.record().entries[0].snapshot.key.kind == Kind::Pin {
            return (p, j);
        }
        let a = store.issue_sync_commit(store.token(), p, private).unwrap();
        complete(store, a, &j, 2, 1).unwrap();
    }
    panic!("no owned Pin request")
}
type Mixed = (
    DevicePrivateKey,
    DeviceAuthorization,
    sync::Handle,
    EntityKey,
    EntityKey,
    journal::Journal,
);
fn mixed(store: &mut Store<'_, '_>, unknown: bool) -> Mixed {
    let (private, proof) = paired(store);
    space_scope(store);
    let raw = owned("mixed-owned", PinOwner::Space("dying-space".into()));
    let key = EntityKey::from_payload(&raw).unwrap();
    let other = owned("mixed-peer", PinOwner::Space("surviving-space".into()));
    let peer = EntityKey::from_payload(&other).unwrap();
    let mut peer_space = PhiEntity::decode(&space()).unwrap();
    let Some(EntityKind::Space(peer_owner)) = &mut peer_space.kind else {
        panic!()
    };
    peer_owner.space_uuid = "surviving-space".into();
    let h = drain(
        store,
        &private,
        &proof,
        &[
            arrival(1, &space()),
            arrival(1, &peer_space.encode()),
            arrival(1, &raw),
            arrival(1, &other),
        ],
    );
    claim_tests::settle_empty(store, &h, &private);
    change(store, &key, 232, false);
    change(store, &peer, 233, false);
    let h = drain(store, &private, &proof, &[]);
    let (p, j) = prepare_pins(store, &h, &private);
    assert_eq!(j.artifact.record().entries.len(), 2);
    if unknown {
        let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
        store.fail_sync_commit(a).unwrap();
    } else {
        drop(p)
    }
    let h = hide_owner(store, &private, &proof);
    assert_eq!(
        journal::read(&store.db, j.artifact.record().context.batch)
            .unwrap()
            .unwrap()
            .status,
        if unknown {
            journal::Status::OutcomeUnknown
        } else {
            journal::Status::Prepared
        }
    );
    (private, proof, h, key, peer, j)
}

#[test]
fn pin_owner_purge_withdraws_whole_unsent_requests_and_defers_unknown_exact_bytes() {
    for unknown in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof, h, key, peer, j) = mixed(&mut store, unknown);
        let result = store
            .sweep_sync_space_retention(store.token(), &h, 1001 + RETENTION_MS)
            .unwrap();
        assert_eq!(
            (result.purged, result.deferred),
            if unknown { (0, 1) } else { (1, 0) }
        );
        if unknown {
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
            let proof = fresh(&mut store, &private);
            let h = drain(&mut store, &private, &proof, &[]);
            let (a, recovered) = issue(&mut store, &h, &private, 225);
            assert_eq!(recovered.artifact.record(), j.artifact.record());
            complete(&mut store, a, &recovered, 2, 1).unwrap();
            let h = drain(&mut store, &private, &proof, &[]);
            purge(&mut store, &h);
        } else {
            let withdrawn = journal::read(&store.db, j.artifact.record().context.batch)
                .unwrap()
                .unwrap();
            assert_eq!(withdrawn.status, journal::Status::WithdrawnUnsent);
            assert_eq!(withdrawn.artifact.record(), j.artifact.record());
            let h = drain(&mut store, &private, &proof, &[]);
            let (a, current) = issue(&mut store, &h, &private, 225);
            assert_eq!(current.artifact.record().entries.len(), 1);
            assert_eq!(current.artifact.record().entries[0].snapshot.key, peer);
            complete(&mut store, a, &current, 2, 1).unwrap();
        }
        absent(&store, &key);
        assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND server_version=2 FROM entity_cursors WHERE kind=4 AND identity=?",[&peer.identity],|r|r.get::<_,bool>(0)).unwrap());
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn pin_owner_purge_capture_withdrawal_and_space_cascade_recover_atomically() {
    for phase in 0..8 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (_, _, h, key, _, j) = mixed(&mut store, false);
        let before = f.scan();
        match phase {
            0=>store.db.execute_batch("CREATE TEMP TRIGGER fail_purge BEFORE DELETE ON spaces BEGIN SELECT RAISE(ABORT,'synthetic Space removal'); END;").unwrap(),
            1=>store.db.execute_batch("CREATE TEMP TRIGGER fail_purge BEFORE DELETE ON space_mappings BEGIN SELECT RAISE(ABORT,'synthetic mapping removal'); END;").unwrap(),
            2=>store.db.execute_batch("CREATE TEMP TRIGGER fail_purge BEFORE UPDATE ON prepared_batches WHEN NEW.status=7 BEGIN SELECT RAISE(ABORT,'synthetic withdrawal'); END;").unwrap(),
            3=>store.db.execute_batch("CREATE TEMP TRIGGER fail_purge BEFORE INSERT ON lifecycle_journals WHEN NEW.kind=29 BEGIN SELECT RAISE(ABORT,'synthetic capture'); END;").unwrap(),
            4=>store.db.execute_batch("CREATE TEMP TRIGGER fail_purge BEFORE DELETE ON entity_cursors WHEN OLD.kind=4 BEGIN SELECT RAISE(ABORT,'synthetic cursor removal'); END;").unwrap(),
            5=>store.failure=Some(Failure::Row),6=>store.failure=Some(Failure::Sequence),_=>store.failure=Some(Failure::Commit),
        }
        assert!(
            store
                .sweep_sync_space_retention(store.token(), &h, 1001 + RETENTION_MS)
                .is_err(),
            "phase {phase}"
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        if phase == 7 {
            absent(&store, &key);
            assert_eq!(
                journal::read(&store.db, j.artifact.record().context.batch)
                    .unwrap()
                    .unwrap()
                    .status,
                journal::Status::WithdrawnUnsent
            );
        } else {
            assert_eq!(f.scan(), before, "phase {phase}");
        }
    }
}

#[test]
fn pin_owner_purge_corrupted_or_missing_history_refuses_mount_without_rewriting() {
    for mutation in [
        "DELETE FROM lifecycle_journals WHERE kind=29",
        "UPDATE lifecycle_journals SET evidence=x'00' WHERE kind=29",
        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=29",
        "UPDATE lifecycle_journals SET stage=0 WHERE kind=29",
        "UPDATE lifecycle_journals SET expected_revision=0 WHERE kind=29",
        "UPDATE lifecycle_journals SET enrollment_epoch=enrollment_epoch+1 WHERE kind=29",
        "UPDATE lifecycle_journals SET target_identity=x'00' WHERE kind=29",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        space_scope(&mut store);
        let raw = owned("corrupt-owner", PinOwner::Space("dying-space".into()));
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &space()), arrival(1, &raw)],
        );
        let h = hide_owner(&mut store, &private, &proof);
        purge(&mut store, &h);
        drop(store);
        f.connection().execute_batch(mutation).unwrap();
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{mutation}");
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn pin_owner_purge_cleanup_retains_history_without_old_authority_after_unknown_commit() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    space_scope(&mut store);
    let raw = owned("cleanup-owner", PinOwner::Space("dying-space".into()));
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &space()), arrival(1, &raw)],
    );
    let h = hide_owner(&mut store, &private, &proof);
    purge(&mut store, &h);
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
    store.failure = Some(Failure::Commit);
    assert!(matches!(
        store.retire_local_sync_metadata(store.token(), op),
        Err(Error::CommitOutcomeUnknown)
    ));
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=29",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert!(
        crate::data::pins::expiry::retained_keys(&store.db)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn pin_owner_purge_held_input_history_and_page_marker_recover_together() {
    let mut reached = 0;
    for failure in [
        Failure::SyncPage(0),
        Failure::SyncPage(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ]
    .into_iter()
    .chain((0..12).map(Failure::SyncPin))
    {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        space_scope(&mut store);
        let raw = owned("held-fault", PinOwner::Space("dying-space".into()));
        let key = EntityKey::from_payload(&raw).unwrap();
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &space()), arrival(1, &raw)],
        );
        hide_owner(&mut store, &private, &proof);
        let h = drain(&mut store, &private, &proof, &[arrival(2, &raw)]);
        purge(&mut store, &h);
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        store.failure = Some(failure);
        let result = finish(
            &mut store,
            &h,
            &private,
            &page(b"owned-history-drained", false, &[]),
        );
        let exhausted = matches!(failure, Failure::SyncPin(_)) && result.is_ok();
        assert!(result.is_err() || exhausted, "{failure:?}");
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        if failure == Failure::Commit || exhausted {
            assert_eq!(
                store
                    .sync_state(store.token())
                    .unwrap()
                    .unwrap()
                    .marker
                    .as_deref(),
                Some(b"owned-history-drained".as_slice())
            );
            assert!(store.db.query_row("SELECT local_claim IS NULL AND server_version=2 AND pending_delete=0 FROM entity_cursors WHERE kind=4 AND identity=?",[&key.identity],|r|r.get::<_,bool>(0)).unwrap());
            assert!(store.db.query_row("SELECT disposition=10 FROM unreadable_arrivals WHERE tag_hash=? AND server_version=2",[key.tag().unwrap()],|r|r.get::<_,bool>(0)).unwrap());
        } else {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        if exhausted {
            assert!(reached >= 2);
            return;
        }
        if matches!(failure, Failure::SyncPin(_)) {
            reached += 1
        }
    }
    panic!("held owner input callbacks did not finish")
}

#[test]
fn pin_owner_purge_retains_original_pending_rejected_ack_and_remote_terminal_incarnations() {
    for case in 0..7 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        space_scope(&mut store);
        let raw = owned("retired-decision", PinOwner::Space("dying-space".into()));
        let key = EntityKey::from_payload(&raw).unwrap();
        let first = arrival(1, &raw);
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &space()), first.clone()],
        );
        claim_tests::settle_empty(&mut store, &h, &private);
        if case == 5 {
            drain(
                &mut store,
                &private,
                &proof,
                &[entity(&key.tag().unwrap(), 2, true, &[])],
            );
        } else {
            if case == 6 {
                change(&mut store, &key, 232, false);
                let h = drain(&mut store, &private, &proof, &[]);
                let (a, j) = issue(&mut store, &h, &private, 205);
                complete(&mut store, a, &j, 0, 4).unwrap();
            }
            change(&mut store, &key, 230, true);
            if (1..=4).contains(&case) {
                for i in 0..if case == 4 { 1 } else { case } {
                    let h = drain(&mut store, &private, &proof, &[]);
                    let (a, j) = issue(&mut store, &h, &private, 210 + i * 4);
                    complete(
                        &mut store,
                        a,
                        &j,
                        if case == 4 { 2 } else { 0 },
                        if case == 4 { 1 } else { 4 },
                    )
                    .unwrap();
                }
            }
            if case == 6 {
                let h = drain(&mut store, &private, &proof, &[]);
                claim_tests::settle_empty(&mut store, &h, &private);
            }
        }
        let h = hide_owner(&mut store, &private, &proof);
        purge(&mut store, &h);
        absent(&store, &key);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        drain(&mut store, &private, &proof, &[]);
        absent(&store, &key);
        drain(&mut store, &private, &proof, &[first]);
        if case == 6 {
            assert!(store.db.query_row("SELECT local_claim IS NULL AND deleted_at_ms IS NOT NULL AND pending_delete=0 AND server_version=1 FROM entity_cursors WHERE kind=4 AND identity=?",[&key.identity],|r|r.get::<_,bool>(0)).unwrap());
        } else {
            absent(&store, &key)
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn pin_owner_purge_drains_actual_held_input_after_physical_cascade_without_recreating_rows() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    space_scope(&mut store);
    let raw = owned("retired-held", PinOwner::Space("dying-space".into()));
    let key = EntityKey::from_payload(&raw).unwrap();
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &space()), arrival(1, &raw)],
    );
    hide_owner(&mut store, &private, &proof);
    let h = drain(&mut store, &private, &proof, &[arrival(2, &raw)]);
    purge(&mut store, &h);
    assert!(store.db.query_row("SELECT local_claim IS NULL AND server_version=1 FROM entity_cursors WHERE kind=4 AND identity=?",[&key.identity],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof, &[]);
    assert!(store.db.query_row("SELECT local_claim IS NULL AND server_version=2 AND pending_delete=0 FROM entity_cursors WHERE kind=4 AND identity=?",[&key.identity],|r|r.get::<_,bool>(0)).unwrap());
    assert!(store.db.query_row("SELECT disposition=10 FROM unreadable_arrivals WHERE tag_hash=? AND server_version=2",[key.tag().unwrap()],|r|r.get::<_,bool>(0)).unwrap());
    assert_eq!(
        store
            .sweep_sync_space_retention(store.token(), &h, 1001 + RETENTION_MS)
            .unwrap()
            .purged,
        0
    );
    absent(&store, &key);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pin_owner_purge_preserves_accepted_history_and_only_consumes_actual_later_inputs() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    space_scope(&mut store);
    let raw = owned("owner-retired", PinOwner::Space("dying-space".into()));
    let key = EntityKey::from_payload(&raw).unwrap();
    let first = arrival(1, &raw);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &space()), first.clone()],
    );
    let id: String = store
        .db
        .query_row(
            "SELECT local_claim FROM entity_cursors WHERE kind=4 AND identity=?",
            [&key.identity],
            |r| r.get(0),
        )
        .unwrap();
    let h = hide_owner(&mut store, &private, &proof);
    purge(&mut store, &h);
    absent(&store, &key);
    assert!(
        !store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                [&id],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=29",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    for input in [
        vec![],
        vec![first],
        vec![entity(&key.tag().unwrap(), 2, true, &[])],
        vec![],
    ] {
        drain(&mut store, &private, &proof, &input);
        absent(&store, &key);
    }
    drain(&mut store, &private, &proof, &[arrival(3, &raw)]);
    assert!(store.db.query_row("SELECT local_claim IS NULL AND server_version=3 AND deleted_at_ms IS NOT NULL AND pending_delete=0 FROM entity_cursors WHERE kind=4 AND identity=?",[&key.identity],|r|r.get::<_,bool>(0)).unwrap());
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=27",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pin_owner_purge_after_accepted_revival_and_invalid_keeps_the_consumed_death_proof() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    space_scope(&mut store);
    let raw = owned("revived-history", PinOwner::Space("dying-space".into()));
    let key = EntityKey::from_payload(&raw).unwrap();
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &space()), arrival(1, &raw)],
    );
    claim_tests::settle_empty(&mut store, &h, &private);
    change(&mut store, &key, 232, false);
    let death = entity(&key.tag().unwrap(), 2, true, &[]);
    let h = drain(&mut store, &private, &proof, std::slice::from_ref(&death));
    let (a, j) = issue(&mut store, &h, &private, 210);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.base_server_version,
        2
    );
    complete(&mut store, a, &j, 3, 1).unwrap();
    change(&mut store, &key, 233, false);
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, j) = issue(&mut store, &h, &private, 215);
    complete(&mut store, a, &j, 0, 4).unwrap();
    let h = hide_owner(&mut store, &private, &proof);
    purge(&mut store, &h);
    absent(&store, &key);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    drain(&mut store, &private, &proof, &[]);
    absent(&store, &key);
    drain(&mut store, &private, &proof, &[death]);
    absent(&store, &key);
    drain(&mut store, &private, &proof, &[arrival(4, &raw)]);
    assert!(store.db.query_row("SELECT local_claim IS NULL AND server_version=4 AND deleted_at_ms IS NOT NULL FROM entity_cursors WHERE kind=4 AND identity=?",[&key.identity],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pin_owner_purge_and_completion_expiry_keep_the_latest_real_incarnation() {
    for expiry_first in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        space_scope(&mut store);
        let raw = owned("retirement-order", PinOwner::Space("dying-space".into()));
        let key = EntityKey::from_payload(&raw).unwrap();
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &space()), arrival(1, &raw)],
        );
        if expiry_first {
            let h = drain(
                &mut store,
                &private,
                &proof,
                &[entity(&key.tag().unwrap(), 2, true, &[])],
            );
            let wall: i64 = store
                .db
                .query_row(
                    "SELECT deleted_at_ms FROM entity_cursors WHERE kind=4 AND identity=?",
                    [&key.identity],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                store
                    .sweep_sync_pin_cursor_retention(store.token(), &h, wall + RETENTION_MS + 1)
                    .unwrap()
                    .expired,
                1
            );
            absent(&store, &key);
            drain(&mut store, &private, &proof, &[arrival(3, &raw)]);
        }
        let h = hide_owner(&mut store, &private, &proof);
        purge(&mut store, &h);
        absent(&store, &key);
        // A newer actual orphan gets its own completion receipt. Its later
        // expiry supersedes both older histories without borrowing their CAS.
        let h = drain(&mut store, &private, &proof, &[arrival(4, &raw)]);
        let wall: i64 = store
            .db
            .query_row(
                "SELECT deleted_at_ms FROM entity_cursors WHERE kind=4 AND identity=?",
                [&key.identity],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            store
                .sweep_sync_pin_cursor_retention(store.token(), &h, wall + RETENTION_MS + 1)
                .unwrap()
                .expired,
            1
        );
        absent(&store, &key);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        for input in [
            vec![],
            vec![entity(&key.tag().unwrap(), 5, true, &[])],
            vec![],
        ] {
            drain(&mut store, &private, &proof, &input);
            absent(&store, &key);
        }
        drain(&mut store, &private, &proof, &[arrival(6, &raw)]);
        assert!(store.db.query_row("SELECT local_claim IS NULL AND server_version=6 AND deleted_at_ms IS NOT NULL FROM entity_cursors WHERE kind=4 AND identity=?",[&key.identity],|r|r.get::<_,bool>(0)).unwrap());
        let h = drain(&mut store, &private, &proof, &[]);
        assert_eq!(
            store
                .sweep_sync_space_retention(store.token(), &h, 1001 + RETENTION_MS)
                .unwrap()
                .purged,
            0
        );
        absent(&store, &key);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn pin_owner_purge_later_death_and_page_marker_recover_together() {
    let mut reached = 0;
    for failure in [
        Failure::SyncPage(0),
        Failure::SyncPage(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ]
    .into_iter()
    .chain((0..12).map(Failure::SyncPin))
    {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        space_scope(&mut store);
        let raw = owned("retired-death-fault", PinOwner::Space("dying-space".into()));
        let key = EntityKey::from_payload(&raw).unwrap();
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &space()), arrival(1, &raw)],
        );
        let h = hide_owner(&mut store, &private, &proof);
        purge(&mut store, &h);
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        store.failure = Some(failure);
        let result = finish(
            &mut store,
            &h,
            &private,
            &page(
                b"retired-death",
                false,
                &[entity(&key.tag().unwrap(), 2, true, &[])],
            ),
        );
        let exhausted = matches!(failure, Failure::SyncPin(_)) && result.is_ok();
        assert!(result.is_err() || exhausted, "{failure:?}");
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        absent(&store, &key);
        if failure == Failure::Commit || exhausted {
            assert_eq!(
                store
                    .sync_state(store.token())
                    .unwrap()
                    .unwrap()
                    .marker
                    .as_deref(),
                Some(b"retired-death".as_slice())
            );
            assert!(store.db.query_row("SELECT disposition=7 FROM unreadable_arrivals WHERE tag_hash=? AND server_version=2",[key.tag().unwrap()],|r|r.get::<_,bool>(0)).unwrap());
            assert!(
                !store
                    .db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM unmatched_tombstones WHERE tag_hash=?)",
                        [key.tag().unwrap()],
                        |r| r.get::<_, bool>(0)
                    )
                    .unwrap()
            );
        } else {
            assert_eq!(f.scan(), before, "{failure:?}")
        }
        if exhausted {
            assert!(reached >= 3);
            return;
        }
        if matches!(failure, Failure::SyncPin(_)) {
            reached += 1
        }
    }
    panic!("retired death callbacks did not finish")
}
