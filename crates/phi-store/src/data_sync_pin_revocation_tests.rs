//! Hidden containing Spaces revoke yielded rows, never a missing mapping alone.
use super::super::orphan_tests::{hide, owned, space, space_scope};
use super::*;
use phi_core::sync::prepared::EntityKey;

fn rename_space_pin(store: &mut Store<'_, '_>, id: &str, operation: u8) {
    let (profile, kind, space): (String, i64, Option<String>) = store
        .db
        .query_row(
            "SELECT profile_id,space_ref_kind,space_id FROM tab_rows WHERE local_id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    let request = Request {
        store: store.token().store,
        operation: OperationId::from_bytes([operation; 16]),
        expected_revision: None,
        command: Command::EditPin(phi_core::pins::Edit {
            id: LocalTabId::new(id.into()).unwrap(),
            owner: phi_core::pins::Owner::Space {
                profile: LocalProfileId::new(profile).unwrap(),
                space: if kind == 0 {
                    SpaceRef::Default
                } else {
                    SpaceRef::Space(LocalSpaceId::new(space.unwrap()).unwrap())
                },
            },
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            title: Some(format!("local survivor {operation}")),
            url: None,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(_)
    ));
}

fn yielded(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    pair: bool,
) -> (sync::Handle, EntityKey, String) {
    space_scope(store);
    let mut raw = owned("yield-revoke", PinOwner::Space("dying-space".into()));
    let mut entries = vec![arrival(1, &space())];
    if pair {
        let mut a = PhiEntity::decode(&raw).unwrap();
        let Some(EntityKind::PinTab(p)) = &mut a.kind else {
            panic!()
        };
        p.split_partner_uuid = Some(SettingValue::string("yield-peer", 100));
        raw = a.encode();
        let mut b =
            PhiEntity::decode(&owned("yield-peer", PinOwner::Space("dying-space".into()))).unwrap();
        let Some(EntityKind::PinTab(p)) = &mut b.kind else {
            panic!()
        };
        p.split_partner_uuid = Some(SettingValue::string("yield-revoke", 100));
        p.rank = Some(SettingValue::string("W", 100));
        entries.push(arrival(1, &b.encode()));
    }
    entries.push(arrival(1, &raw));
    let key = EntityKey::from_payload(&raw).unwrap();
    let h = drain(store, private, proof, &entries);
    claim_tests::settle_empty(store, &h, private);
    let id: String = store
        .db
        .query_row(
            "SELECT local_claim FROM entity_cursors WHERE kind=4 AND identity=?",
            [&key.identity],
            |r| r.get(0),
        )
        .unwrap();
    rename_space_pin(store, &id, 230);
    let h = begin(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(
            b"pin-yield",
            false,
            &[entity(&key.tag().unwrap(), 2, true, &[])],
        ),
    )
    .unwrap();
    assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND pending_outbound IS NOT NULL AND deleted_at_ms IS NOT NULL AND server_payload IS NULL AND reconciled_payload IS NULL FROM entity_cursors WHERE kind=4 AND identity=?",[&key.identity],|r|r.get::<_,bool>(0)).unwrap());
    (h, key, id)
}
fn hidden(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> sync::Handle {
    store
        .end_sync_round(store.token(), h, store.sync_session.observed_time())
        .unwrap();
    let h = begin(store, private, proof);
    hide(store, &h, private);
    h
}
fn prepare(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
) -> Result<Preparation, Error> {
    store.prepare_sync_next(
        store.token(),
        h,
        OperationId::from_bytes([240; 16]),
        private,
    )
}
fn absent(store: &Store<'_, '_>, key: &EntityKey, id: &str) {
    assert!(
        !store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                [id],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    assert!(store.db.query_row("SELECT local_claim IS NULL AND pending_outbound IS NULL AND deleted_at_ms IS NOT NULL AND pending_delete=0 FROM entity_cursors WHERE kind=4 AND identity=?",[&key.identity],|r|r.get::<_,bool>(0)).unwrap());
}
/// Hold rule (owner decision 2026-10-30): deletion-only revocation of a yielded
/// Pin in a hidden Space does not run while a scope choice is pending. The
/// yielded cursor, row and request stay unchanged through reopen. Cancel ends
/// the hold and ordinary preparation then revokes; alternatively the Space
/// lifecycle owner's retention purge clears the follower dependency and Apply
/// ends the hold.
#[test]
fn pending_scope_holds_hidden_owner_revocation_until_apply_or_cancel() {
    for apply in [false, true] {
        hidden_owner_hold(apply);
    }
}
fn hidden_owner_hold(apply: bool) {
    use crate::data::pin_scope::follower::{Dependency, Progress, Trigger};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, key, id) = yielded(&mut store, &private, &proof, false);
    let pending = request_scope(&mut store, phi_core::pins::Scope::Profile);
    hidden(&mut store, &h, &private, &proof);
    let yielded_cursor = |store: &Store<'_, '_>| -> Vec<Vec<rusqlite::types::Value>> {
        let mut q = store
            .db
            .prepare("SELECT * FROM entity_cursors WHERE kind=4 ORDER BY identity")
            .unwrap();
        let width = q.column_count();
        q.query_map([], |r| (0..width).map(|i| r.get(i)).collect())
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let before = yielded_cursor(&store);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = super::retired_scope_tests::empty_round(&mut store, &private, &proof);
    let progress = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    let Progress::Waiting(wait) = progress else {
        panic!("{progress:?}")
    };
    assert!(
        wait.dependencies.contains(&Dependency::SpaceAvailability),
        "{wait:?}"
    );
    // Publication stays fenced and the deletion-only owner does not run.
    assert!(matches!(
        prepare(&mut store, &h, &private).unwrap(),
        Preparation::Blocked(_)
    ));
    assert_eq!(yielded_cursor(&store), before);
    assert!(
        store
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
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .pending,
        Some(pending.clone())
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(yielded_cursor(&store), before);
    let proof = fresh(&mut store, &private);
    if apply {
        // Space lifecycle event: the real retention deadline purges the Space
        // (and its Pin history through the existing owner-purge proof). The
        // follower re-evaluates and Apply ends the hold.
        let h = super::retired_scope_tests::empty_round(&mut store, &private, &proof);
        assert_eq!(
            store
                .sweep_sync_space_retention(
                    store.token(),
                    &h,
                    1001 + phi_core::sync::space_deletion::RETENTION_MS
                )
                .unwrap()
                .purged,
            1
        );
        assert!(matches!(
            store
                .follow_pin_scope_at(store.token(), 1, Trigger::Wake, Some(date()))
                .unwrap(),
            Progress::Applied { .. }
        ));
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!(state.actual, phi_core::pins::Scope::Profile);
    } else {
        cancel_scope(&mut store, &pending);
        // Publish the cancelled Settings register, then the ordinary
        // publication cycle runs deletion-only revocation.
        super::retired_scope_tests::settle_scope_setting(&mut store, &private, &proof, 250);
        let h = drain(&mut store, &private, &proof, &[]);
        for operation in 120..140u8 {
            let p = store
                .prepare_sync_next(
                    store.token(),
                    &h,
                    OperationId::from_bytes([operation; 16]),
                    &private,
                )
                .unwrap();
            if !matches!(p, Preparation::Blocked(publish::Block::MetadataPending)) {
                break;
            }
        }
        absent(&store, &key, &id);
    }
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn a_hidden_space_revokes_a_yielded_pin_before_new_publication_and_keeps_the_real_death() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, key, id) = yielded(&mut store, &private, &proof, false);
    hidden(&mut store, &h, &private, &proof);
    let h = drain(&mut store, &private, &proof, &[]);
    claim_tests::settle_empty(&mut store, &h, &private);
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
    assert!(store.db.query_row("SELECT local_claim IS NULL AND pending_outbound IS NULL AND server_version=2 AND deleted_at_ms IS NOT NULL AND pending_delete=0 FROM entity_cursors WHERE kind=4 AND identity=?",[&key.identity],|r|r.get::<_,bool>(0)).unwrap());
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT disposition FROM unreadable_arrivals WHERE tag_hash=? AND server_version=2",
                [key.tag().unwrap()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        7
    );
    assert!(
        !store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind IN(24,27))",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn yielded_pin_unknown_revival_settles_exactly_before_hidden_owner_rechecks() {
    for code in [1, 2, 4] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (h, key, id) = yielded(&mut store, &private, &proof, false);
        let (a, j) = issue(&mut store, &h, &private, 210);
        let exact = a.body().to_vec();
        drop(a);
        let h = hidden(&mut store, &h, &private, &proof);
        assert!(
            crate::data::pins::plan_revocations(&store.db)
                .unwrap()
                .is_none()
        );
        let (a, recovered) = issue(&mut store, &h, &private, 220);
        assert_eq!(a.body(), exact);
        assert_eq!(recovered.artifact.record(), j.artifact.record());
        assert!(
            store
                .db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                    [&id],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap()
        );
        complete(&mut store, a, &recovered, 3, code).unwrap();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = drain(&mut store, &private, &proof, &[]);
        let result = prepare(&mut store, &h, &private).unwrap();
        if code == 2 {
            assert!(matches!(
                result,
                Preparation::Blocked(publish::Block::MetadataPending)
            ));
            absent(&store, &key, &id)
        } else {
            assert!(matches!(result, Preparation::NoChange));
            assert!(
                store
                    .db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                        [&id],
                        |r| r.get::<_, bool>(0)
                    )
                    .unwrap()
            );
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn yielded_pin_revocation_after_unsent_withdrawal_is_atomic_at_each_write() {
    for pair in [false, true] {
        let mut completed = false;
        let mut visited = 0;
        for failure in [Failure::Row, Failure::Sequence, Failure::Commit]
            .into_iter()
            .chain((0..24).map(Failure::SyncPinRevocation))
        {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            let (h, key, id) = yielded(&mut store, &private, &proof, pair);
            let Preparation::Ready(p) = prepare(&mut store, &h, &private).unwrap() else {
                panic!("missing initial reservation")
            };
            drop(p);
            let batch:Vec<u8>=store.db.query_row("SELECT b.batch_uuid FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE b.status=0 AND c.kind=4",[],|r|r.get(0)).unwrap();
            let batch = BatchId::from_bytes(batch.try_into().unwrap());
            let h = hidden(&mut store, &h, &private, &proof);
            // Landing the Space page also revisits the retained actual Pin death.
            // That earlier page already withdrew the unsent revival reservation.
            assert_eq!(
                journal::read(&store.db, batch).unwrap().unwrap().status,
                journal::Status::WithdrawnUnsent
            );
            let before = f.scan();
            store.failure = Some(failure);
            let result = prepare(&mut store, &h, &private);
            let exhausted = matches!(failure, Failure::SyncPinRevocation(_)) && result.is_ok();
            assert!(result.is_err() || exhausted, "{failure:?}");
            drop(store);
            let store = Store::open(&mut control, &f.path).unwrap();
            if failure == Failure::Commit || exhausted {
                absent(&store, &key, &id);
                assert_eq!(
                    journal::read(&store.db, batch).unwrap().unwrap().status,
                    journal::Status::WithdrawnUnsent
                );
            } else {
                assert_eq!(f.scan(), before, "{failure:?}")
            }
            if exhausted {
                assert!(visited >= 3);
                completed = true;
                break;
            }
            if matches!(failure, Failure::SyncPinRevocation(_)) {
                visited += 1
            }
        }
        assert!(
            completed,
            "Pin revocation callback enumeration did not terminate for pair={pair}"
        );
    }
}

#[test]
fn yielded_pin_revocation_preserves_a_retained_peers_exact_split_intent() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, key, id) = yielded(&mut store, &private, &proof, true);
    let peer = EntityKey::from_payload(&owned("yield-peer", PinOwner::Space("dying-space".into())))
        .unwrap();
    let before:(String,Vec<u8>,Vec<u8>)=store.db.query_row("SELECT local_claim,server_payload,reconciled_payload FROM entity_cursors WHERE kind=4 AND identity=?",[&peer.identity],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    let h = hidden(&mut store, &h, &private, &proof);
    assert!(matches!(
        prepare(&mut store, &h, &private).unwrap(),
        Preparation::Blocked(publish::Block::MetadataPending)
    ));
    absent(&store, &key, &id);
    assert!(store.db.query_row("SELECT local_claim=? AND server_payload=? AND reconciled_payload=? AND pending_outbound IS NULL AND pending_partner_lineage=CAST('yield-revoke' AS BLOB) FROM entity_cursors WHERE kind=4 AND identity=?",params![before.0,before.1,before.2,peer.identity],|r|r.get::<_,bool>(0)).unwrap());
    assert!(
        store
            .db
            .query_row(
                "SELECT split_partner IS NULL AND layout IS NULL FROM tab_rows WHERE local_id=?",
                [before.0],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn temporary_or_unrelated_owner_failures_cannot_revoke_a_yielded_pin() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    yielded(&mut store, &private, &proof, false);
    for sql in [
        "DELETE FROM space_mappings WHERE global_uuid=CAST('dying-space' AS BLOB)",
        "UPDATE profiles SET availability=1 WHERE local_id='Default'",
        "UPDATE entity_cursors SET pending_tombstone=1 WHERE kind=2 AND identity=CAST('dying-space' AS BLOB)",
        "UPDATE spaces SET visibility=1 WHERE local_id=(SELECT local_ref_id FROM space_mappings WHERE global_uuid=CAST('dying-space' AS BLOB))",
        "UPDATE entity_cursors SET hidden=1 WHERE kind=2 AND identity=CAST('default-space' AS BLOB)",
    ] {
        store.db.execute_batch("SAVEPOINT owner_probe").unwrap();
        store.db.execute_batch(sql).unwrap();
        let before = store.db.total_changes();
        assert!(
            crate::data::pins::plan_revocations(&store.db)
                .unwrap()
                .is_none(),
            "{sql}"
        );
        assert_eq!(store.db.total_changes(), before);
        store
            .db
            .execute_batch("ROLLBACK TO owner_probe; RELEASE owner_probe")
            .unwrap();
    }
}

#[test]
fn yielded_pin_revocation_resumes_in_bounded_batches_without_new_wire_deletions() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    space_scope(&mut store);
    let raws: Vec<_> = (0..51)
        .map(|n| {
            owned(
                &format!("bounded-{n:03}"),
                PinOwner::Space("dying-space".into()),
            )
        })
        .collect();
    let mut entries = vec![arrival(1, &space())];
    entries.extend(raws.iter().map(|raw| arrival(1, raw)));
    let h = drain(&mut store, &private, &proof, &entries);
    claim_tests::settle_empty(&mut store, &h, &private);
    let mut deaths = Vec::new();
    for (n, raw) in raws.iter().enumerate() {
        let key = EntityKey::from_payload(raw).unwrap();
        let id: String = store
            .db
            .query_row(
                "SELECT local_claim FROM entity_cursors WHERE kind=4 AND identity=?",
                [&key.identity],
                |r| r.get(0),
            )
            .unwrap();
        rename_space_pin(&mut store, &id, 60 + n as u8);
        deaths.push(entity(&key.tag().unwrap(), 2, true, &[]));
    }
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"many-yields", false, &deaths),
    )
    .unwrap();
    let h = hidden(&mut store, &h, &private, &proof);
    for remaining in [26, 1, 0] {
        assert!(matches!(
            prepare(&mut store, &h, &private).unwrap(),
            Preparation::Blocked(publish::Block::MetadataPending)
        ));
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap(),
            remaining
        );
    }
    assert!(matches!(
        prepare(&mut store, &h, &private).unwrap(),
        Preparation::NoChange
    ));
    assert_eq!(store.db.query_row("SELECT count(*) FROM entity_cursors WHERE kind=4 AND server_version=2 AND deleted_at_ms IS NOT NULL AND local_claim IS NULL AND pending_outbound IS NULL AND pending_delete=0",[],|r|r.get::<_,i64>(0)).unwrap(),51);
    assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_commits WHERE kind=4) OR EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=24)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn yielded_pin_revocation_plan_cannot_cross_a_changed_storage_sequence() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, _, _) = yielded(&mut store, &private, &proof, false);
    hidden(&mut store, &h, &private, &proof);
    let plan = crate::data::pins::plan_revocations(&store.db)
        .unwrap()
        .unwrap();
    let tx = store.db.unchecked_transaction().unwrap();
    tx.execute(
        "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
        [],
    )
    .unwrap();
    let changes = tx.total_changes();
    assert!(matches!(
        crate::data::pins::revoke_yielded(&tx, &plan, 1000, |_| Ok(())),
        Err(Error::StaleSession)
    ));
    assert_eq!(tx.total_changes(), changes);
    tx.rollback().unwrap();
}
