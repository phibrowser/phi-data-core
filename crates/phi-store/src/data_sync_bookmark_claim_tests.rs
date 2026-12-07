//! First identity claims must exist with the exact request before transport.
use super::*;

pub(super) fn settle_settings(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
) {
    let Preparation::Ready(p) = store
        .prepare_sync_settings(
            store.token(),
            h,
            OperationId::from_bytes([219; 16]),
            private,
        )
        .unwrap()
    else {
        panic!()
    };
    let j = journal::read(&store.db, BatchId::from_bytes([219; 16]))
        .unwrap()
        .unwrap();
    assert_eq!(
        j.artifact.record().entries[0].snapshot.key.kind,
        Kind::Settings
    );
    let a = store.issue_sync_commit(store.token(), p, private).unwrap();
    complete(store, a, &j, 2, 1).unwrap();
}

fn local_claim(db: &Connection, row: &LocalTabId) -> Option<Vec<u8>> {
    db.query_row(
        "SELECT sync_uuid FROM tab_rows WHERE local_id=?",
        [row.as_str()],
        |r| r.get(0),
    )
    .unwrap()
}

pub(super) fn create_distinct(store: &mut Store<'_, '_>, op: u8) -> LocalTabId {
    use phi_core::bookmarks::movement::Parent;
    let mut change = super::super::super::super::bookmark_creation::command();
    change.operation = OperationId::from_bytes([op; 16]);
    change.expected_revision = None;
    let Command::CreateBookmark(b) = &mut change.command else {
        panic!()
    };
    b.title = Some("same content".into());
    b.destination.parent = Parent::UseRoot;
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &change, date()).unwrap()
    else {
        panic!()
    };
    ids[0].clone()
}

pub(super) fn initial_preparation(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
) -> (publish::Prepared, journal::Journal) {
    let mut next = 220u8;
    for _ in 0..128 {
        let operation = OperationId::from_bytes([next; 16]);
        let p = match store
            .prepare_sync_next(store.token(), h, operation, private)
            .unwrap()
        {
            Preparation::Ready(p) => p,
            Preparation::Blocked(publish::Block::MetadataPending) => continue,
            other => panic!("initial Bookmark preparation: {other:?}"),
        };
        let j = journal::read(&store.db, BatchId::from_bytes(*operation.as_bytes()))
            .unwrap()
            .unwrap();
        if j.artifact.record().entries[0].snapshot.key.kind == Kind::Bookmark {
            return (p, j);
        }
        let a = store.issue_sync_commit(store.token(), p, private).unwrap();
        assert_eq!(
            complete(store, a, &j, 2, 1).unwrap(),
            publish::Progress::Accepted
        );
        next = next.checked_add(1).unwrap();
    }
    panic!("no initial Bookmark preparation")
}

#[test]
fn first_bookmark_claim_and_request_survive_restart_before_or_after_dispatch() {
    for dispatched in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (folder, child) = unsigned_tree(&mut store);
        let before:(TimestampValue,TimestampValue,i64,i64) = store.db.query_row("SELECT created_at,updated_at,content_stamp,revision FROM tab_rows WHERE local_id=?",[folder.as_str()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
        let h = drain(&mut store, &private, &proof, &[]);
        let (p, j) = initial_preparation(&mut store, &h, &private);
        assert_eq!(j.status, journal::Status::Prepared);
        assert_eq!(j.artifact.record().entries.len(), 1);
        let sent = &j.artifact.record().entries[0].snapshot;
        assert_eq!(sent.local_claim.as_deref(), Some(folder.as_str()));
        assert_eq!(sent.base_server_version, 0);
        assert_eq!(sent.base_server_id, None);
        assert_eq!(sent.local_revision, before.3);
        let folder_identity = sent.key.identity.clone();
        assert_ne!(folder_identity, folder.as_str().as_bytes());
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT sync_uuid FROM tab_rows WHERE local_id=?",
                    [folder.as_str()],
                    |r| r.get::<_, Vec<u8>>(0)
                )
                .unwrap(),
            folder_identity
        );
        let claimed:(String,Option<Vec<u8>>,Option<Vec<u8>>) = store.db.query_row("SELECT local_claim,pending_outbound,server_payload FROM entity_cursors WHERE kind=3 AND identity=?",[&folder_identity],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!(
            claimed,
            (folder.as_str().into(), sent.projection.clone(), None)
        );
        assert!(
            store
                .db
                .query_row(
                    "SELECT sync_uuid IS NULL FROM tab_rows WHERE local_id=?",
                    [child.as_str()],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap()
        );
        if dispatched {
            let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
            assert_eq!(a.body(), j.artifact.request().body());
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = drain(&mut store, &private, &proof, &[]);
        let (a, recovered) = issue(&mut store, &h, &private, 225);
        assert_eq!(a.body(), j.artifact.request().body());
        assert_eq!(recovered.artifact.record(), j.artifact.record());
        assert_eq!(recovered.attempt, if dispatched { 2 } else { 1 });
        complete(&mut store, a, &recovered, 1, 1).unwrap();
        let (a, child_request) = issue(&mut store, &h, &private, 230);
        assert_eq!(child_request.artifact.record().entries.len(), 1);
        let sent = &child_request.artifact.record().entries[0].snapshot;
        assert_eq!(sent.local_claim.as_deref(), Some(child.as_str()));
        let child_identity = sent.key.identity.clone();
        assert_ne!(child_identity, folder_identity);
        let Some(EntityKind::Bookmark(b)) = PhiEntity::decode(sent.projection.as_ref().unwrap())
            .unwrap()
            .kind
        else {
            panic!()
        };
        assert_eq!(value(&b.parent_uuid).str().as_bytes(), folder_identity);
        complete(&mut store, a, &child_request, 1, 1).unwrap();
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        for (local, id) in [(&folder, &folder_identity), (&child, &child_identity)] {
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT sync_uuid FROM tab_rows WHERE local_id=?",
                        [local.as_str()],
                        |r| r.get::<_, Vec<u8>>(0)
                    )
                    .unwrap(),
                *id
            );
        }
        let after:(TimestampValue,TimestampValue,i64,i64) = store.db.query_row("SELECT created_at,updated_at,content_stamp,revision FROM tab_rows WHERE local_id=?",[folder.as_str()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
        assert_eq!(after, before);
    }
}

#[test]
fn bookmark_row_cursor_and_exact_request_share_all_prepare_failure_boundaries() {
    for failure in [
        Failure::SyncBookmarkClaim(0),
        Failure::SyncBookmarkClaim(1),
        Failure::SyncBookmarkClaim(2),
        Failure::SyncBookmarkClaim(3),
        Failure::SyncPrepared(0),
        Failure::SyncPrepared(1),
        Failure::SyncPrepared(2),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let rows = [
            create_distinct(&mut store, 150),
            create_distinct(&mut store, 151),
        ];
        let h = drain(&mut store, &private, &proof, &[]);
        settle_settings(&mut store, &h, &private);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store
                .prepare_sync_next(
                    store.token(),
                    &h,
                    OperationId::from_bytes([220; 16]),
                    &private
                )
                .is_err(),
            "{failure:?}"
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let retained = journal::read(&store.db, BatchId::from_bytes([220; 16])).unwrap();
        if failure == Failure::Commit {
            let j = retained.unwrap();
            assert_eq!(j.status, journal::Status::Prepared);
            assert_eq!(j.artifact.record().entries.len(), 2);
            for entry in &j.artifact.record().entries {
                let s = &entry.snapshot;
                let row = rows
                    .iter()
                    .find(|r| Some(r.as_str()) == s.local_claim.as_deref())
                    .unwrap();
                assert_eq!(local_claim(&store.db, row), Some(s.key.identity.clone()));
                assert!(store.db.query_row("SELECT local_claim=? AND pending_outbound=? FROM entity_cursors WHERE kind=3 AND identity=?",params![row.as_str(),s.projection,s.key.identity],|r|r.get::<_,bool>(0)).unwrap());
            }
            let proof = fresh(&mut store, &private);
            let h = drain(&mut store, &private, &proof, &[]);
            let (a, recovered) = issue(&mut store, &h, &private, 225);
            assert_eq!(recovered.artifact.record(), j.artifact.record());
            complete(&mut store, a, &recovered, 1, 1).unwrap();
        } else {
            assert!(retained.is_none());
            assert!(rows.iter().all(|row| local_claim(&store.db, row).is_none()));
            assert_eq!(f.scan(), before, "{failure:?}");
            let proof = fresh(&mut store, &private);
            let h = drain(&mut store, &private, &proof, &[]);
            let (a, j) = issue(&mut store, &h, &private, 220);
            assert_eq!(
                j.artifact.record().context.request,
                OperationId::from_bytes([220; 16])
            );
            complete(&mut store, a, &j, 1, 1).unwrap();
        }
    }
}

#[test]
fn first_claim_survives_unsent_replacement_and_unknown_create_never_resurrects_deleted_rows() {
    for dispatched in [false, true] {
        for deleted in [false, true] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            let (folder, child) = unsigned_tree(&mut store);
            let h = drain(&mut store, &private, &proof, &[]);
            let (p, j) = initial_preparation(&mut store, &h, &private);
            let id =
                String::from_utf8(j.artifact.record().entries[0].snapshot.key.identity.clone())
                    .unwrap();
            let attempt =
                dispatched.then(|| store.issue_sync_commit(store.token(), p, &private).unwrap());
            if deleted {
                remove(&mut store, &id);
            } else {
                rename(&mut store, &id, 235);
            }
            if let Some(a) = attempt {
                complete(&mut store, a, &j, 1, 1).unwrap();
            }
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let proof = fresh(&mut store, &private);
            let h = drain(&mut store, &private, &proof, &[]);
            if deleted {
                assert_eq!(
                    store
                        .db
                        .query_row(
                            "SELECT count(*) FROM tab_rows WHERE local_id IN(?,?)",
                            params![folder.as_str(), child.as_str()],
                            |r| r.get::<_, i64>(0)
                        )
                        .unwrap(),
                    0
                );
                let c:(bool,bool,Option<String>) = store.db.query_row("SELECT pending_delete,deleted_before_publish,local_claim FROM entity_cursors WHERE kind=3 AND identity=?",[id.as_bytes()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
                assert_eq!(c, (dispatched, !dispatched, None));
                if dispatched {
                    let (a, deletion) = issue(&mut store, &h, &private, 230);
                    assert_eq!(deletion.artifact.record().entries.len(), 1);
                    assert!(deletion.artifact.record().entries[0].snapshot.deleted);
                    assert_eq!(
                        deletion.artifact.record().entries[0].snapshot.key.identity,
                        id.as_bytes()
                    );
                    complete(&mut store, a, &deletion, 2, 1).unwrap();
                    assert!(store.db.query_row("SELECT pending_delete=0 AND local_claim IS NULL AND deleted_at_ms IS NOT NULL FROM entity_cursors WHERE kind=3 AND identity=?",[id.as_bytes()],|r|r.get::<_,bool>(0)).unwrap());
                } else {
                    assert!(matches!(
                        store
                            .prepare_sync_next(
                                store.token(),
                                &h,
                                OperationId::from_bytes([230; 16]),
                                &private
                            )
                            .unwrap(),
                        Preparation::NoChange
                    ));
                }
                let old = journal::read(&store.db, j.artifact.record().context.batch)
                    .unwrap()
                    .unwrap();
                assert_eq!(old.artifact.record(), j.artifact.record());
                assert_eq!(
                    old.status,
                    if dispatched {
                        journal::Status::Processed
                    } else {
                        journal::Status::WithdrawnUnsent
                    }
                );
            } else {
                assert_eq!(
                    local_claim(&store.db, &folder),
                    Some(id.as_bytes().to_vec())
                );
                let (a, replacement) = issue(&mut store, &h, &private, 230);
                let s = replacement
                    .artifact
                    .record()
                    .entries
                    .iter()
                    .map(|e| &e.snapshot)
                    .find(|s| s.key.identity == id.as_bytes())
                    .unwrap();
                assert_eq!(s.base_server_version, if dispatched { 1 } else { 0 });
                let Some(EntityKind::Bookmark(b)) =
                    PhiEntity::decode(s.projection.as_ref().unwrap())
                        .unwrap()
                        .kind
                else {
                    panic!()
                };
                assert_eq!(value(&b.title).str(), "local title 235");
                complete(&mut store, a, &replacement, 2, 1).unwrap();
                assert_eq!(
                    local_claim(&store.db, &folder),
                    Some(id.as_bytes().to_vec())
                );
            }
        }
    }
}

#[test]
fn new_equal_content_rows_keep_distinct_claims_and_only_selected_rows_gain_identities() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let rows: Vec<_> = (150..177)
        .map(|op| create_distinct(&mut store, op))
        .collect();
    let h = drain(&mut store, &private, &proof, &[]);
    let (p, j) = initial_preparation(&mut store, &h, &private);
    assert_eq!(j.artifact.record().entries.len(), 25);
    let claimed: BTreeSet<_> = rows
        .iter()
        .filter_map(|id| local_claim(&store.db, id))
        .collect();
    assert_eq!(claimed.len(), 25);
    assert_eq!(
        claimed,
        j.artifact
            .record()
            .entries
            .iter()
            .map(|e| e.snapshot.key.identity.clone())
            .collect()
    );
    let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
    complete(&mut store, a, &j, 1, 1).unwrap();
    let (a, last) = issue(&mut store, &h, &private, 230);
    assert_eq!(last.artifact.record().entries.len(), 2);
    complete(&mut store, a, &last, 1, 1).unwrap();
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    let all: BTreeSet<_> = rows
        .iter()
        .map(|id| local_claim(&store.db, id).unwrap())
        .collect();
    assert_eq!(all.len(), 27);
    assert!(claimed.is_subset(&all));
}

fn no_bookmark_request(store: &mut Store<'_, '_>, h: &sync::Handle, private: &DevicePrivateKey) {
    for _ in 0..128 {
        match store
            .prepare_sync_next(
                store.token(),
                h,
                OperationId::from_bytes([240; 16]),
                private,
            )
            .unwrap()
        {
            Preparation::Blocked(publish::Block::MetadataPending) => continue,
            Preparation::NoChange | Preparation::Blocked(_) => return,
            other => panic!("unexpected preparation: {other:?}"),
        }
    }
    panic!("did not exhaust bounded preparation")
}

#[test]
fn actual_arrivals_defer_only_new_claims_for_one_round_and_old_parked_evidence_cannot_starve_them()
{
    for parked in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let row = create_distinct(&mut store, 150);
        let incoming = bookmark(
            "received",
            if parked { "absent-parent" } else { "" },
            false,
            100,
        );
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[
                arrival(1, &incoming),
                arrival(1, &bookmark("established", "", false, 100)),
            ],
        );
        settle_settings(&mut store, &h, &private);
        // An existing claim's edit still publishes in the deferred owner.
        let established = BookmarkUuid::new("established".into()).unwrap();
        rename(&mut store, established.as_str(), 235);
        let (a, j) = issue(&mut store, &h, &private, 220);
        assert_eq!(j.artifact.record().entries.len(), 1);
        assert_eq!(
            j.artifact.record().entries[0].snapshot.key.identity,
            established.as_bytes()
        );
        complete(&mut store, a, &j, 2, 1).unwrap();
        no_bookmark_request(&mut store, &h, &private);
        assert!(local_claim(&store.db, &row).is_none());
        let h = drain(&mut store, &private, &proof, &[]);
        if parked {
            assert!(store.db.query_row("SELECT pending_inbound IS NOT NULL FROM entity_cursors WHERE kind=3 AND identity=CAST('received' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
        }
        let (a, j) = issue(&mut store, &h, &private, 230);
        assert_eq!(j.artifact.record().entries.len(), 1);
        assert_eq!(
            j.artifact.record().entries[0]
                .snapshot
                .local_claim
                .as_deref(),
            Some(row.as_str())
        );
        complete(&mut store, a, &j, 1, 1).unwrap();
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert!(local_claim(&store.db, &row).is_some());
    }
}

#[test]
fn new_bookmark_claim_waits_for_current_owner_rank_and_attributed_logical_intent() {
    for withheld in 0..5 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let row = create_distinct(&mut store, 150);
        let h = drain(&mut store, &private, &proof, &[]);
        settle_settings(&mut store, &h, &private);
        let before = f.scan();
        // Admission-only synthetic snapshots; every mutation is rolled back.
        // These are not source imports or production ways to detach intent.
        store.db.execute_batch("BEGIN").unwrap();
        match withheld {
            0 => {
                store
                    .db
                    .execute(
                        "UPDATE tab_rows SET rank=NULL WHERE local_id=?",
                        [row.as_str()],
                    )
                    .unwrap();
            }
            1 => {
                store
                    .db
                    .execute(
                        "UPDATE tab_rows SET content_stamp=NULL WHERE local_id=?",
                        [row.as_str()],
                    )
                    .unwrap();
            }
            2 => {
                store
                    .db
                    .execute(
                        "UPDATE tab_rows SET location_stamp=NULL WHERE local_id=?",
                        [row.as_str()],
                    )
                    .unwrap();
            }
            3 => {
                store
                    .db
                    .execute(
                        "UPDATE profiles SET availability=1 WHERE local_id='Default'",
                        [],
                    )
                    .unwrap();
            }
            4 => {
                store.db.execute("UPDATE entity_cursors SET hidden=1 WHERE kind=2 AND identity=CAST('default-space' AS BLOB)",[]).unwrap();
            }
            _ => unreachable!(),
        }
        let proposed = BookmarkUuid::from_uuid_bytes([199; 16]);
        assert!(
            crate::data::sync::bookmarks::initial_publication_snapshot(
                &store.db,
                row.as_str(),
                &proposed
            )
            .unwrap()
            .is_none(),
            "{withheld}"
        );
        assert!(local_claim(&store.db, &row).is_none());
        store.db.execute_batch("ROLLBACK").unwrap();
        assert_eq!(f.scan(), before);
        let (a, j) = issue(&mut store, &h, &private, 220);
        assert_eq!(
            j.artifact.record().entries[0]
                .snapshot
                .local_claim
                .as_deref(),
            Some(row.as_str())
        );
        complete(&mut store, a, &j, 1, 1).unwrap();
    }
}

#[test]
fn first_claim_request_sizing_reserves_only_the_fitting_prefix() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let rows: Vec<_> = (150..153)
        .map(|op| create_distinct(&mut store, op))
        .collect();
    // Synthetic large accepted local content, independent of request encoding.
    let large = "x".repeat(2 * 1024 * 1024);
    store
        .commit_lifecycle(|db| {
            for row in &rows {
                db.execute(
                    "UPDATE tab_rows SET title=? WHERE local_id=?",
                    params![large, row.as_str()],
                )?;
            }
            Ok(())
        })
        .unwrap();
    let h = drain(&mut store, &private, &proof, &[]);
    let (p, j) = initial_preparation(&mut store, &h, &private);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(
        rows.iter()
            .filter(|r| local_claim(&store.db, r).is_some())
            .count(),
        1
    );
    let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
    complete(&mut store, a, &j, 1, 1).unwrap();
    for op in [230, 231] {
        let (a, j) = issue(&mut store, &h, &private, op);
        assert_eq!(j.artifact.record().entries.len(), 1);
        complete(&mut store, a, &j, 1, 1).unwrap();
    }
    assert!(rows.iter().all(|r| local_claim(&store.db, r).is_some()));
}

#[test]
fn indivisible_new_bookmark_reports_oversize_without_minting_or_repeating_unbounded_work() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let row = create_distinct(&mut store, 150);
    store
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE tab_rows SET title=? WHERE local_id=?",
                params!["x".repeat(5 * 1024 * 1024), row.as_str()],
            )?;
            Ok(())
        })
        .unwrap();
    let h = drain(&mut store, &private, &proof, &[]);
    settle_settings(&mut store, &h, &private);
    let mut exhausted = false;
    for _ in 0..2 {
        match store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([220; 16]),
                &private,
            )
            .unwrap()
        {
            Preparation::Blocked(publish::Block::MetadataPending) => {}
            Preparation::Blocked(publish::Block::Oversized) => {
                exhausted = true;
                break;
            }
            other => panic!("wrong oversize disposition: {other:?}"),
        }
    }
    assert!(
        exhausted,
        "an indivisible proposal must not repeat MetadataPending indefinitely"
    );
    assert!(local_claim(&store.db, &row).is_none());
    assert!(
        journal::read(&store.db, BatchId::from_bytes([220; 16]))
            .unwrap()
            .is_none()
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert!(local_claim(&store.db, &row).is_none());
}

#[test]
fn first_claim_refuses_existing_or_deleted_identity_and_a_reused_operation_without_partial_writes()
{
    for deleted in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let occupied = phi_core::ids::generate_bookmark_uuid(
            store.token.store,
            OperationId::from_bytes([220; 16]),
            0,
        );
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &bookmark(occupied.as_str(), "", false, 100))],
        );
        settle_settings(&mut store, &h, &private);
        if deleted {
            remove(&mut store, occupied.as_str());
        }
        let row = create_distinct(&mut store, 150);
        let h = drain(&mut store, &private, &proof, &[]);
        if deleted {
            // The implemented tombstone section runs before new live claims.
            let (a, j) = issue(&mut store, &h, &private, 215);
            assert_eq!(j.artifact.record().entries.len(), 1);
            assert!(j.artifact.record().entries[0].snapshot.deleted);
            assert_eq!(
                j.artifact.record().entries[0].snapshot.key.identity,
                occupied.as_bytes()
            );
            complete(&mut store, a, &j, 2, 1).unwrap();
        }
        let before = f.scan();
        assert!(matches!(
            store.prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([220; 16]),
                &private
            ),
            Err(Error::RecoveryRequired)
        ));
        assert!(local_claim(&store.db, &row).is_none());
        assert_eq!(f.scan(), before);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = drain(&mut store, &private, &proof, &[]);
        let before = f.scan();
        assert!(matches!(
            store.prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([150; 16]),
                &private
            ),
            Err(Error::OperationIdConflict)
        ));
        assert!(local_claim(&store.db, &row).is_none());
        assert_eq!(f.scan(), before);
        let h = drain(&mut store, &private, &proof, &[]);
        let (a, j) = issue(&mut store, &h, &private, 225);
        let s = &j.artifact.record().entries[0].snapshot;
        assert_eq!(s.local_claim.as_deref(), Some(row.as_str()));
        assert_ne!(s.key.identity, occupied.as_bytes());
        complete(&mut store, a, &j, 1, 1).unwrap();
    }
}

#[test]
fn an_oversized_unsigned_row_does_not_block_an_independent_small_first_claim() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let large = create_distinct(&mut store, 150);
    let small = create_distinct(&mut store, 151);
    store
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE tab_rows SET title=? WHERE local_id=?",
                params!["x".repeat(5 * 1024 * 1024), large.as_str()],
            )?;
            Ok(())
        })
        .unwrap();
    let h = drain(&mut store, &private, &proof, &[]);
    let (p, j) = initial_preparation(&mut store, &h, &private);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(
        j.artifact.record().entries[0]
            .snapshot
            .local_claim
            .as_deref(),
        Some(small.as_str())
    );
    assert!(local_claim(&store.db, &large).is_none());
    let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
    complete(&mut store, a, &j, 1, 1).unwrap();
    no_bookmark_request(&mut store, &h, &private);
    assert!(local_claim(&store.db, &large).is_none());
    assert!(local_claim(&store.db, &small).is_some());
}
