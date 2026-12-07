//! Owner disappearance may revoke only a proven yield, preserving all survivors.
use super::super::orphan_tests::{hide, ordinary_space, owned, stage};
use super::revival_tests::death;
use super::*;

fn yielded_tree(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> (sync::Handle, LocalTabId) {
    drain(
        store,
        private,
        proof,
        &[
            arrival(1, &ordinary_space()),
            arrival(1, &owned("yielded", "", "dying-space", true)),
            arrival(1, &owned("survivor", "yielded", "dying-space", false)),
        ],
    );
    let parent = local(&store.db, "yielded");
    let mut request = super::super::super::super::bookmark_creation::command();
    request.operation = OperationId::from_bytes([237; 16]);
    request.expected_revision = None;
    let Command::CreateBookmark(b) = &mut request.command else {
        panic!()
    };
    let (profile, space): (String, String) = store
        .db
        .query_row(
            "SELECT profile_id,space_id FROM tab_rows WHERE local_id=?",
            [&parent],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    b.destination.owner = phi_core::bookmarks::movement::Owner {
        profile: LocalProfileId::new(profile).unwrap(),
        space: SpaceRef::Space(LocalSpaceId::new(space).unwrap()),
    };
    b.destination.parent =
        phi_core::bookmarks::movement::Parent::Explicit(LocalTabId::new(parent).unwrap());
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &request, date()).unwrap()
    else {
        panic!()
    };
    rename(store, "yielded", 235);
    let h = begin(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(b"yielded-tree", false, &[death("yielded", 2)]),
    )
    .unwrap();
    (h, ids[0].clone())
}
fn hidden_owner(
    store: &mut Store<'_, '_>,
    old: &sync::Handle,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> sync::Handle {
    store
        .end_sync_round(store.token(), old, store.sync_session.observed_time())
        .unwrap();
    let h = begin(store, private, proof);
    stage(store, &h, private);
    hide(store, &h);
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
        OperationId::from_bytes([230; 16]),
        private,
    )
}
fn revoked(store: &Store<'_, '_>, unsigned: &LocalTabId) {
    assert!(store.db.query_row("SELECT local_claim IS NULL AND pending_outbound IS NULL AND deleted_at_ms IS NOT NULL AND pending_delete=0 FROM entity_cursors WHERE kind=3 AND identity=CAST('yielded' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    assert!(
        !store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE sync_uuid=CAST('yielded' AS BLOB))",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    for local in [local(&store.db, "survivor"), unsigned.as_str().to_owned()] {
        assert!(store.db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows t JOIN bookmark_roots r ON r.root_id=t.parent_id WHERE t.local_id=?)",[&local],|r|r.get::<_,bool>(0)).unwrap());
    }
    assert!(
        store
            .db
            .query_row(
                "SELECT sync_uuid IS NULL FROM tab_rows WHERE local_id=?",
                [unsigned.as_str()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
}

#[test]
fn yielded_bookmark_hidden_owner_revokes_unsent_reservation_and_lifts_signed_and_unsigned_children()
{
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, unsigned) = yielded_tree(&mut store, &private, &proof);
    let (p, j) = claim_tests::initial_preparation(&mut store, &h, &private);
    assert_eq!(j.artifact.record().entries[0].snapshot.key, key("yielded"));
    drop(p);
    let h = hidden_owner(&mut store, &h, &private, &proof);
    assert!(matches!(
        prepare(&mut store, &h, &private).unwrap(),
        Preparation::Blocked(publish::Block::MetadataPending)
    ));
    revoked(&store, &unsigned);
    assert_eq!(
        journal::read(&store.db, j.artifact.record().context.batch)
            .unwrap()
            .unwrap()
            .status,
        journal::Status::WithdrawnUnsent
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    revoked(&store, &unsigned);
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof, &[]);
    let before = f.scan();
    assert!(matches!(
        prepare(&mut store, &h, &private).unwrap(),
        Preparation::NoChange
    ));
    assert_eq!(f.scan(), before);
}

#[test]
fn yielded_bookmark_hidden_owner_waits_for_unknown_revival_and_rechecks_the_actual_outcome() {
    for code in [1, 2, 4] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (h, unsigned) = yielded_tree(&mut store, &private, &proof);
        let (a, j) = issue(&mut store, &h, &private, 220);
        let exact = a.body().to_vec();
        drop(a);
        let h = hidden_owner(&mut store, &h, &private, &proof);
        let (a, recovered) = issue(&mut store, &h, &private, 225);
        assert_eq!(a.body(), exact);
        assert_eq!(recovered.artifact.record(), j.artifact.record());
        assert!(store.db.query_row("SELECT local_claim IS NOT NULL FROM entity_cursors WHERE kind=3 AND identity=CAST('yielded' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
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
            revoked(&store, &unsigned);
        } else {
            assert!(matches!(result, Preparation::NoChange));
            assert!(store.db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows WHERE sync_uuid=CAST('yielded' AS BLOB))",[],|r|r.get::<_,bool>(0)).unwrap());
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn yielded_bookmark_hidden_owner_revocation_is_atomic_at_every_reached_boundary() {
    let mut visited = 0;
    for failure in [Failure::Row, Failure::Sequence, Failure::Commit]
        .into_iter()
        .chain((0..32).map(Failure::SyncBookmark))
    {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (h, unsigned) = yielded_tree(&mut store, &private, &proof);
        let (p, j) = claim_tests::initial_preparation(&mut store, &h, &private);
        drop(p);
        let h = hidden_owner(&mut store, &h, &private, &proof);
        let before = f.scan();
        store.failure = Some(failure);
        let result = prepare(&mut store, &h, &private);
        let exhausted = matches!(failure, Failure::SyncBookmark(_)) && result.is_ok();
        if !exhausted {
            assert!(result.is_err(), "{failure:?}");
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        if exhausted || failure == Failure::Commit {
            revoked(&store, &unsigned);
            assert_eq!(
                journal::read(&store.db, j.artifact.record().context.batch)
                    .unwrap()
                    .unwrap()
                    .status,
                journal::Status::WithdrawnUnsent
            );
        } else {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        if exhausted {
            assert!(visited >= 5);
            return;
        }
        if matches!(failure, Failure::SyncBookmark(_)) {
            visited += 1;
        }
    }
    panic!("Revocation callback enumeration did not terminate");
}

#[test]
fn yielded_bookmark_temporary_owner_failures_hold_without_revoking_or_reauthoring() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    yielded_tree(&mut store, &private, &proof);
    // Read-only boundary probes. These temporary conditions cannot become
    // destructive authority, even when the old diagnostic cursor is retained.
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
            crate::data::sync::bookmarks::revocation_candidates(&store.db)
                .unwrap()
                .is_empty(),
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
fn yielded_bookmark_moved_to_a_live_space_does_not_borrow_its_old_owners_death() {
    use phi_core::bookmarks::movement::{Destination, MoveRequest, Owner, Parent, Selection};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, _) = yielded_tree(&mut store, &private, &proof);
    let parent = LocalTabId::new(local(&store.db, "yielded")).unwrap();
    let space: String = store
        .db
        .query_row(
            "SELECT space_id FROM tab_rows WHERE local_id=?",
            [parent.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    let change = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([239; 16]),
        expected_revision: None,
        command: Command::MoveBookmarks(MoveRequest {
            selection: Selection::new(vec![parent.clone()]).unwrap(),
            source: Owner {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                space: SpaceRef::Space(LocalSpaceId::new(space).unwrap()),
            },
            destination: Destination {
                owner: Owner {
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    space: SpaceRef::Default,
                },
                parent: Parent::UseRoot,
            },
            index: None,
        }),
    };
    store.execute_at(store.token(), &change, date()).unwrap();
    let h = hidden_owner(&mut store, &h, &private, &proof);
    let (a, j) = issue(&mut store, &h, &private, 220);
    let sent = &j.artifact.record().entries[0].snapshot;
    assert_eq!(sent.key, key("yielded"));
    assert_eq!(sent.base_server_version, 2);
    assert_eq!(sent.local_claim.as_deref(), Some(parent.as_str()));
    assert!(sent.dependencies.contains(&EntityKey {
        kind: Kind::Space,
        identity: b"default-space".to_vec()
    }));
    complete(&mut store, a, &j, 3, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn yielded_bookmark_revocation_clock_failure_rolls_back_rows_and_unsent_withdrawal() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, unsigned) = yielded_tree(&mut store, &private, &proof);
    let (p, _) = claim_tests::initial_preparation(&mut store, &h, &private);
    drop(p);
    let h = hidden_owner(&mut store, &h, &private, &proof);
    let before = f.scan();
    let fault = Connection::open(f.dir.join("control.sqlite")).unwrap();
    fault.execute_batch("CREATE TRIGGER fail_yield_clock BEFORE UPDATE OF high_water ON control_meta WHEN NEW.high_water>OLD.high_water BEGIN SELECT RAISE(ABORT,'synthetic revocation clock failure'); END").unwrap();
    assert!(matches!(
        prepare(&mut store, &h, &private),
        Err(Error::Control(_))
    ));
    assert_eq!(f.scan(), before);
    fault
        .execute_batch("DROP TRIGGER fail_yield_clock")
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof, &[]);
    type Dates = (
        TimestampValue,
        TimestampValue,
        Option<TimestampValue>,
        Option<TimestampValue>,
        Option<i64>,
    );
    let dates = |db: &Connection| -> Dates {
        db.query_row("SELECT created_at,updated_at,content_edited_at,location_edited_at,content_stamp FROM tab_rows WHERE sync_uuid=CAST('survivor' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap()
    };
    let original_dates = dates(&store.db);
    assert!(matches!(
        prepare(&mut store, &h, &private).unwrap(),
        Preparation::Blocked(publish::Block::MetadataPending)
    ));
    revoked(&store, &unsigned);
    let repaired: i64 = store
        .db
        .query_row(
            "SELECT location_stamp FROM tab_rows WHERE sync_uuid=CAST('survivor' AS BLOB)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(store.control.state().unwrap().high_water >= repaired);
    assert_eq!(dates(&store.db), original_dates);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    revoked(&store, &unsigned);
    assert!(store.control.state().unwrap().high_water >= repaired);
}

#[test]
fn yielded_bookmark_revocation_withdraws_a_mixed_unsent_batch_without_losing_its_live_owner_peer() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    yielded_tree(&mut store, &private, &proof);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &bookmark("live-owner-peer", "", false, 100))],
    );
    rename(&mut store, "live-owner-peer", 236);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"peer-death", false, &[death("live-owner-peer", 2)]),
    )
    .unwrap();
    let (p, j) = claim_tests::initial_preparation(&mut store, &h, &private);
    assert_eq!(j.artifact.record().entries.len(), 2);
    drop(p);
    let h = hidden_owner(&mut store, &h, &private, &proof);
    assert!(matches!(
        prepare(&mut store, &h, &private).unwrap(),
        Preparation::Blocked(publish::Block::MetadataPending)
    ));
    assert_eq!(
        journal::read(&store.db, j.artifact.record().context.batch)
            .unwrap()
            .unwrap()
            .status,
        journal::Status::WithdrawnUnsent
    );
    let (a, replacement) = issue(&mut store, &h, &private, 225);
    assert_eq!(replacement.artifact.record().entries.len(), 1);
    assert_eq!(
        replacement.artifact.record().entries[0].snapshot.key,
        key("live-owner-peer")
    );
    assert_eq!(
        replacement.artifact.record().entries[0]
            .snapshot
            .base_server_version,
        2
    );
    complete(&mut store, a, &replacement, 3, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
