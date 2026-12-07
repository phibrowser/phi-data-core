//! Real Store dispatcher, immutable requests and Bookmark receipt transitions.
use super::*;
use crate::data::sync::{
    bookmarks::publication_snapshot as snapshot,
    journal,
    publish::{self, Preparation},
};
use phi_core::{ids::BatchId, projection::Kind};
use std::collections::BTreeSet;
#[path = "data_sync_bookmark_claim_tests.rs"]
mod claim_tests;
#[path = "data_sync_bookmark_cursor_expiry_tests.rs"]
mod cursor_expiry_tests;
#[path = "data_sync_bookmark_delete_failure_tests.rs"]
mod delete_failure_tests;
#[path = "data_sync_bookmark_delete_publish_tests.rs"]
mod delete_publish_tests;
#[path = "data_sync_bookmark_delete_recovery_tests.rs"]
mod delete_recovery_tests;
#[path = "data_sync_bookmark_new_survivor_tests.rs"]
mod new_survivor_tests;
#[path = "data_sync_bookmark_owner_purge_tests.rs"]
mod owner_purge_tests;
#[path = "data_sync_bookmark_revival_tests.rs"]
mod revival_tests;
#[path = "data_sync_bookmark_revocation_tests.rs"]
mod revocation_tests;
#[path = "data_sync_bookmark_ties_tests.rs"]
mod ties_tests;
type LiveState = (
    Vec<u8>,
    Vec<u8>,
    Option<Vec<u8>>,
    Option<String>,
    bool,
    Option<i64>,
);

fn drain(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    entities: &[Vec<u8>],
) -> sync::Handle {
    let (id, name) = metadata_tests::mapped(store);
    let mut arrivals = Vec::new();
    if !store.db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=6 AND identity=? AND server_payload IS NOT NULL)",[id.as_bytes()],|r|r.get::<_,bool>(0)).unwrap() {
        arrivals.push(arrival(1,&metadata_tests::profile(&id,&name,100)));
    }
    if !store.db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=2 AND identity=CAST('default-space' AS BLOB) AND server_payload IS NOT NULL)",[],|r|r.get::<_,bool>(0)).unwrap() {
        arrivals.push(arrival(1,&space()));
    }
    arrivals.extend_from_slice(entities);
    let h = begin(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(b"bookmark-publish", false, &arrivals),
    )
    .unwrap();
    h
}
fn rename(store: &mut Store<'_, '_>, id: &str, op: u8) {
    let mut change = request(op, &format!("local title {op}"));
    change.expected_revision = None;
    let Command::RenameBookmark(edit) = &mut change.command else {
        panic!()
    };
    edit.id = LocalTabId::new(local(&store.db, id)).unwrap();
    let (profile, space): (String, Option<String>) = store
        .db
        .query_row(
            "SELECT profile_id,space_id FROM tab_rows WHERE local_id=?",
            [edit.id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    edit.profile = LocalProfileId::new(profile).unwrap();
    edit.space = space.map_or(SpaceRef::Default, |s| {
        SpaceRef::Space(LocalSpaceId::new(s).unwrap())
    });
    assert!(matches!(
        store.execute_at(store.token(), &change, date()).unwrap(),
        Outcome::Changed(_)
    ));
}
fn remove(store: &mut Store<'_, '_>, id: &str) {
    remove_at(store, id, 238)
}
fn remove_at(store: &mut Store<'_, '_>, id: &str, operation: u8) {
    use phi_core::bookmarks::{
        deletion::DeleteRequest,
        movement::{Owner, Selection},
    };
    let local_id = local(&store.db, id);
    let (profile, space): (String, Option<String>) = store
        .db
        .query_row(
            "SELECT profile_id,space_id FROM tab_rows WHERE local_id=?",
            [&local_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let change = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([operation; 16]),
        expected_revision: None,
        command: Command::DeleteBookmarks(DeleteRequest {
            selection: Selection::new(vec![LocalTabId::new(local_id).unwrap()]).unwrap(),
            owner: Owner {
                profile: LocalProfileId::new(profile).unwrap(),
                space: space.map_or(SpaceRef::Default, |s| {
                    SpaceRef::Space(LocalSpaceId::new(s).unwrap())
                }),
            },
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &change, date()).unwrap(),
        Outcome::Changed(_)
    ));
}
fn response(j: &journal::Journal, version: u64, code: u64) -> Vec<u8> {
    let entries: Vec<_> = j
        .artifact
        .record()
        .entries
        .iter()
        .flat_map(|e| {
            let id = e
                .snapshot
                .base_server_id
                .clone()
                .unwrap_or_else(|| format!("server-{}", e.snapshot.key.tag().unwrap()));
            [
                vec![11],
                int(2, code),
                bytes(3, id.as_bytes()),
                int(6, version),
                vec![12],
            ]
            .concat()
        })
        .collect();
    [bytes(1, &entries), int(4, 0), bytes(6, b"birthday")].concat()
}
fn complete(
    store: &mut Store<'_, '_>,
    attempt: publish::Attempt,
    j: &journal::Journal,
    version: u64,
    code: u64,
) -> Result<publish::Progress, Error> {
    store.finish_sync_commit(
        attempt,
        HttpResponse {
            headers: &[],
            received: ReceivedAt {
                wall_ms: 1000,
                monotonic_ms: store.sync_session.observed_time(),
            },
            status: 200,
            body: &response(j, version, code),
        },
    )
}
fn issue(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
    base: u8,
) -> (publish::Attempt, journal::Journal) {
    let mut next = base;
    for _ in 0..128 {
        let p = match store
            .prepare_sync_next(
                store.token(),
                h,
                OperationId::from_bytes([next; 16]),
                private,
            )
            .unwrap()
        {
            Preparation::Ready(p) => p,
            Preparation::Blocked(publish::Block::MetadataPending) => continue,
            other => panic!("Bookmark publication: {other:?}"),
        };
        let a = store.issue_sync_commit(store.token(), p, private).unwrap();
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
            .find(|j| j.artifact.record().exact_request == a.body())
            .unwrap();
        if j.artifact.record().entries[0].snapshot.key.kind == Kind::Bookmark {
            return (a, j);
        }
        assert_eq!(
            complete(store, a, &j, 2, 1).unwrap(),
            publish::Progress::Accepted
        );
        next = next.checked_add(1).unwrap();
    }
    panic!("no Bookmark request")
}
fn key(id: &str) -> EntityKey {
    EntityKey {
        kind: Kind::Bookmark,
        identity: id.as_bytes().to_vec(),
    }
}

#[test]
fn bookmark_live_ack_keeps_exact_sent_bytes_and_preserves_later_edit_or_physical_delete() {
    for later in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &bookmark("publish", "", false, 100))],
        );
        let local_id = local(&store.db, "publish");
        store
            .commit_lifecycle(|db| crate::data::bookmark_projection::refresh(db, &local_id))
            .unwrap();
        assert!(snapshot(&store.db, &key("publish")).unwrap().is_none());
        rename(&mut store, "publish", 235);
        let (a, j) = issue(&mut store, &h, &private, 220);
        assert_eq!(j.artifact.record().entries.len(), 1);
        let sent = j.artifact.record().entries[0]
            .snapshot
            .projection
            .clone()
            .unwrap();
        let mut decision = None;
        if later == 1 {
            rename(&mut store, "publish", 236);
        }
        if later == 2 {
            remove(&mut store, "publish");
            decision=Some(store.db.query_row("SELECT delete_decided_at FROM entity_cursors WHERE kind=3 AND identity=CAST('publish' AS BLOB)",[],|r|r.get::<_,i64>(0)).unwrap());
        }
        assert_eq!(
            complete(&mut store, a, &j, 2, 1).unwrap(),
            publish::Progress::Accepted
        );
        let state: LiveState=store.db.query_row("SELECT server_payload,reconciled_payload,pending_outbound,local_claim,pending_delete,delete_decided_at FROM entity_cursors WHERE kind=3 AND identity=CAST('publish' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).unwrap();
        assert_eq!((state.0, state.1), (sent.clone(), sent));
        assert_eq!(state.4, later == 2);
        assert_eq!(state.5, decision);
        assert_eq!(state.3.is_some(), later != 2);
        assert_eq!(state.2.is_some(), later == 1);
        if later == 1 {
            assert_eq!(
                state.2,
                Some(
                    crate::data::bookmark_projection::project(
                        &store.db,
                        state.3.as_deref().unwrap()
                    )
                    .unwrap()
                    .unwrap()
                    .encode()
                )
            );
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn bookmark_unknown_request_reopens_and_settles_exact_bytes_before_newer_local_intent() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &bookmark("publish", "", false, 100))],
    );
    rename(&mut store, "publish", 235);
    let (a, old) = issue(&mut store, &h, &private, 220);
    let original = a.body().to_vec();
    rename(&mut store, "publish", 236);
    drop(a);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, j) = issue(&mut store, &h, &private, 225);
    assert_eq!(a.body(), original);
    assert_eq!(j.artifact.record(), old.artifact.record());
    assert_eq!(j.attempt, 2);
    complete(&mut store, a, &j, 2, 1).unwrap();
    assert!(snapshot(&store.db, &key("publish")).unwrap().is_some());
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, j) = issue(&mut store, &h, &private, 230);
    assert_ne!(a.body(), original);
    complete(&mut store, a, &j, 3, 1).unwrap();
    assert!(snapshot(&store.db, &key("publish")).unwrap().is_none());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_parent_invalid_repair_requires_accepted_recreation_before_child_publication() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[
            arrival(1, &bookmark("z-parent", "", true, 100)),
            arrival(1, &bookmark("a-child", "z-parent", false, 100)),
        ],
    );
    rename(&mut store, "z-parent", 235);
    let (a, j) = issue(&mut store, &h, &private, 220);
    assert_eq!(
        complete(&mut store, a, &j, 0, 4).unwrap(),
        publish::Progress::RetryLater
    );
    rename(&mut store, "a-child", 236);
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, j) = issue(&mut store, &h, &private, 225);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(j.artifact.record().entries[0].snapshot.key, key("z-parent"));
    assert_eq!(
        j.artifact.record().entries[0].snapshot.base_server_version,
        0
    );
    complete(&mut store, a, &j, 2, 1).unwrap();
    let (a, j) = issue(&mut store, &h, &private, 230);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(j.artifact.record().entries[0].snapshot.key, key("a-child"));
    complete(&mut store, a, &j, 2, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_live_receipt_and_exact_journal_reopen_atomically_at_each_durable_failure() {
    for failure in [
        Failure::SyncMetadataReceipt(0),
        Failure::SyncCommit(0),
        Failure::SyncCommit(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &bookmark("publish", "", false, 100))],
        );
        rename(&mut store, "publish", 235);
        let (a, j) = issue(&mut store, &h, &private, 220);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(complete(&mut store, a, &j, 2, 1).is_err(), "{failure:?}");
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let restored = journal::read(&store.db, j.artifact.record().context.batch)
            .unwrap()
            .unwrap();
        assert_eq!(restored.artifact.record(), j.artifact.record());
        if failure == Failure::Commit {
            assert_eq!(restored.status, journal::Status::Processed);
            assert!(snapshot(&store.db, &key("publish")).unwrap().is_none());
        } else {
            assert_eq!(restored.status, journal::Status::OutcomeUnknown);
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn bookmark_create_ack_or_conflict_after_local_delete_preserves_decision_without_resurrection() {
    for code in [1, 2] {
        let f = Fixture::new();
        let db = Connection::open(&f.path).unwrap();
        db.execute_batch("UPDATE entity_cursors SET pending_outbound=reconciled_payload,server_id=NULL,server_version=0,server_payload=NULL,reconciled_payload=NULL,server_provenance=NULL,reconciled_provenance=NULL WHERE kind=3; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1").unwrap();
        drop(db);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = drain(&mut store, &private, &proof, &[]);
        let id = BookmarkUuid::from_uuid_bytes([3; 16]);
        rename(&mut store, id.as_str(), 235);
        let (a, j) = issue(&mut store, &h, &private, 220);
        assert_eq!(
            j.artifact.record().entries[0].snapshot.base_server_version,
            0
        );
        remove(&mut store, id.as_str());
        let decision: i64 = store
            .db
            .query_row(
                "SELECT delete_decided_at FROM entity_cursors WHERE kind=3",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(store.db.query_row("SELECT deleted_before_publish=1 AND pending_delete=0 FROM entity_cursors WHERE kind=3",[],|r|r.get::<_,bool>(0)).unwrap());
        complete(&mut store, a, &j, 1, code).unwrap();
        assert!(store.db.query_row("SELECT deleted_before_publish=0 AND pending_delete=1 AND deleted_at_ms IS NULL AND local_claim IS NULL AND delete_decided_at=? AND server_version=1 FROM entity_cursors WHERE kind=3",[decision],|r|r.get::<_,bool>(0)).unwrap());
        assert!(
            !store
                .db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id='a')",
                    [],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap()
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn bookmark_prepared_projection_cannot_dispatch_after_later_local_intent() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &bookmark("publish", "", false, 100))],
    );
    // Drain settings before retaining the unsent Bookmark proposal.
    rename(&mut store, "publish", 235);
    let (a, j) = issue(&mut store, &h, &private, 220);
    complete(&mut store, a, &j, 2, 1).unwrap();
    rename(&mut store, "publish", 236);
    let h = drain(&mut store, &private, &proof, &[]);
    let Preparation::Ready(p) = store
        .prepare_sync_next(
            store.token(),
            &h,
            OperationId::from_bytes([225; 16]),
            &private,
        )
        .unwrap()
    else {
        panic!()
    };
    rename(&mut store, "publish", 237);
    assert!(matches!(
        store.issue_sync_commit(store.token(), p, &private),
        Err(Error::StaleSession)
    ));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM prepared_batches WHERE status=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, j) = issue(&mut store, &h, &private, 230);
    let payload = PhiEntity::decode(
        j.artifact.record().entries[0]
            .snapshot
            .projection
            .as_ref()
            .unwrap(),
    )
    .unwrap();
    let Some(EntityKind::Bookmark(b)) = payload.kind else {
        panic!()
    };
    assert_eq!(value(&b.title).str(), "local title 237");
    complete(&mut store, a, &j, 3, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_size_rejection_preserves_exact_child_snapshots_and_later_edits_across_restart() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[
            arrival(1, &bookmark("one", "", false, 100)),
            arrival(1, &bookmark("two", "", false, 100)),
        ],
    );
    rename(&mut store, "one", 235);
    rename(&mut store, "two", 236);
    let (a, root) = issue(&mut store, &h, &private, 220);
    assert_eq!(root.artifact.record().entries.len(), 2);
    let reference: serde_json::Value =
        serde_json::from_str(include_str!("../../../compatibility/sync-transport.json")).unwrap();
    let rejection = serde_json::to_vec(
        &reference["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["case"] == "gzip-over")
            .unwrap()["response"],
    )
    .unwrap();
    assert_eq!(
        store
            .finish_sync_commit(
                a,
                HttpResponse {
                    headers: &[],
                    received: ReceivedAt::default(),
                    status: 413,
                    body: &rejection
                }
            )
            .unwrap(),
        publish::Progress::RetryLater
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof, &[]);
    for (i, op) in [225, 230].into_iter().enumerate() {
        let (a, j) = issue(&mut store, &h, &private, op);
        assert_eq!(
            j.artifact.record().context.parent,
            Some(root.artifact.record().context.batch)
        );
        assert_eq!(j.artifact.record().entries.len(), 1);
        assert_eq!(
            j.artifact.record().entries[0].snapshot,
            root.artifact.record().entries[i].snapshot
        );
        if i == 0 {
            rename(&mut store, "one", 237);
        }
        complete(&mut store, a, &j, 2, 1).unwrap();
    }
    assert!(snapshot(&store.db, &key("one")).unwrap().is_some());
    assert!(snapshot(&store.db, &key("two")).unwrap().is_none());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_live_dispatch_slices_at_25_and_retains_the_251st_entry_for_the_next_round() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let arrivals: Vec<_> = (0..251)
        .map(|n| arrival(1, &bookmark(&format!("bulk-{n:03}"), "", false, 100)))
        .collect();
    let h = drain(&mut store, &private, &proof, &arrivals);
    // Synthetic existing claims with explicit local content carriers. This is a
    // dispatcher budget test, not a fixture generated by the publisher itself.
    store
        .commit_lifecycle(|db| {
            let revision = header(db)?.0 + 1;
            for n in 0..251 {
                let id = format!("bulk-{n:03}");
                let bytes: Vec<u8> = db.query_row(
                    "SELECT reconciled_payload FROM entity_cursors WHERE kind=3 AND identity=?",
                    [id.as_bytes()],
                    |r| r.get(0),
                )?;
                let mut entity = PhiEntity::decode(&bytes).unwrap();
                let Some(EntityKind::Bookmark(b)) = &mut entity.kind else {
                    panic!()
                };
                let title = format!("edited {n}");
                b.title = Some(SettingValue::string(&title, 200));
                db.execute(
                    "UPDATE tab_rows SET title=?,content_stamp=200,revision=? WHERE sync_uuid=?",
                    params![title, revision, id.as_bytes()],
                )?;
                db.execute(
                    "UPDATE entity_cursors SET pending_outbound=? WHERE kind=3 AND identity=?",
                    params![entity.encode(), id.as_bytes()],
                )?;
            }
            Ok(())
        })
        .unwrap();
    let mut seen = BTreeSet::new();
    for n in 0..10 {
        let (a, j) = issue(&mut store, &h, &private, 150 + n * 2);
        assert_eq!(j.artifact.record().entries.len(), 25);
        for e in &j.artifact.record().entries {
            assert!(seen.insert(e.snapshot.key.identity.clone()));
        }
        complete(&mut store, a, &j, 2, 1).unwrap();
    }
    assert_eq!(seen.len(), 250);
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([175; 16]),
                &private
            )
            .unwrap(),
        Preparation::NoChange
    ));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, j) = issue(&mut store, &h, &private, 180);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(j.artifact.record().entries[0].snapshot.key, key("bulk-250"));
    complete(&mut store, a, &j, 2, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_invalid_update_starts_repair_then_three_same_intent_create_failures_stop() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, mut proof) = paired(&mut store);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &bookmark("publish", "", false, 100))],
    );
    rename(&mut store, "publish", 235);
    for n in 0..4 {
        let h = drain(&mut store, &private, &proof, &[]);
        let (a, j) = issue(&mut store, &h, &private, 150 + n * 2);
        assert_eq!(
            j.artifact.record().entries[0].snapshot.base_server_version,
            if n == 0 { 1 } else { 0 }
        );
        let progress = complete(&mut store, a, &j, 0, 4).unwrap();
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
                    "SELECT rejection_count FROM live_rejections WHERE kind=3",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            i64::from(n)
        );
        drop(store);
        store = Store::open(&mut control, &f.path).unwrap();
        proof = fresh(&mut store, &private);
    }
    let h = drain(&mut store, &private, &proof, &[]);
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([170; 16]),
                &private
            )
            .unwrap(),
        Preparation::Blocked(publish::Block::RepairRequired)
    ));
    // A distinct user intent gets its own bounded generation.
    rename(&mut store, "publish", 236);
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, j) = issue(&mut store, &h, &private, 175);
    complete(&mut store, a, &j, 2, 1).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM live_rejections WHERE kind=3",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_conflict_harvests_only_association_then_merges_a_versioned_pull_before_retry() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let original = bookmark("publish", "", false, 100);
    let h = drain(&mut store, &private, &proof, &[arrival(1, &original)]);
    rename(&mut store, "publish", 235);
    let (a, j) = issue(&mut store, &h, &private, 220);
    assert_eq!(
        complete(&mut store, a, &j, 7, 2).unwrap(),
        publish::Progress::PullRequired
    );
    let c = cursor(&store.db, "publish");
    assert!(c.0.is_none());
    assert_eq!(c.1, Some(original));
    assert_eq!(store.db.query_row("SELECT server_version FROM entity_cursors WHERE kind=3 AND identity=CAST('publish' AS BLOB)",[],|r|r.get::<_,i64>(0)).unwrap(),7);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"conflict-replay",
            false,
            &[arrival(8, &bookmark("publish", "", false, 101))],
        ),
    )
    .unwrap();
    let (a, j) = issue(&mut store, &h, &private, 225);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.base_server_version,
        8
    );
    let Some(EntityKind::Bookmark(b)) = PhiEntity::decode(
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
    assert_eq!(value(&b.title).str(), "local title 235");
    complete(&mut store, a, &j, 9, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_unknown_settlement_precedes_a_held_newer_arrival_without_losing_that_arrival() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &bookmark("publish", "", false, 100))],
    );
    rename(&mut store, "publish", 235);
    let (a, old) = issue(&mut store, &h, &private, 220);
    let original = a.body().to_vec();
    drop(a);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let remote = arrival(7, &bookmark("publish", "", false, 5000));
    let h = drain(&mut store, &private, &proof, std::slice::from_ref(&remote));
    assert!(snapshot(&store.db, &key("publish")).unwrap().is_none());
    let (a, j) = issue(&mut store, &h, &private, 225);
    assert_eq!(a.body(), original);
    assert_eq!(j.artifact.record(), old.artifact.record());
    complete(&mut store, a, &j, 2, 1).unwrap();
    assert!(store.db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE server_version=7 AND disposition=0)",[],|r|r.get::<_,bool>(0)).unwrap());
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"newer-after-settlement", false, &[remote]),
    )
    .unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT title FROM tab_rows WHERE sync_uuid=CAST('publish' AS BLOB)",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "publish"
    );
    assert_eq!(store.db.query_row("SELECT server_version FROM entity_cursors WHERE kind=3 AND identity=CAST('publish' AS BLOB)",[],|r|r.get::<_,i64>(0)).unwrap(),7);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_descendant_publication_uses_current_space_not_the_frozen_wire_diagnostic() {
    use phi_core::{
        bookmarks::movement::{Destination, MoveRequest, Owner, Parent, Selection},
        commands::CreateSpace,
    };
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[
            arrival(1, &bookmark("moved-parent", "", true, 100)),
            arrival(1, &bookmark("moved-child", "moved-parent", false, 100)),
        ],
    );
    let create = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([224; 16]),
        expected_revision: None,
        command: Command::CreateSpace(CreateSpace {
            profile: LocalProfileId::new("Default".into()).unwrap(),
            name: "Destination".into(),
            color_hex: "#123456".into(),
            icon_name: "circle".into(),
            root_title: "Bookmarks".into(),
            after: None,
        }),
    };
    let Outcome::SpaceCreated { id, .. } =
        store.execute_at(store.token(), &create, date()).unwrap()
    else {
        panic!()
    };
    let source = Owner {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: SpaceRef::Default,
    };
    let movement = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([225; 16]),
        expected_revision: None,
        command: Command::MoveBookmarks(MoveRequest {
            selection: Selection::new(vec![
                LocalTabId::new(local(&store.db, "moved-parent")).unwrap(),
            ])
            .unwrap(),
            source: source.clone(),
            destination: Destination {
                owner: Owner {
                    space: SpaceRef::Space(id.clone()),
                    ..source
                },
                parent: Parent::UseRoot,
            },
            index: None,
        }),
    };
    store.execute_at(store.token(), &movement, date()).unwrap();
    rename(&mut store, "moved-child", 235);
    let (a, j) = issue(&mut store, &h, &private, 150);
    let actual: Vec<u8> = store
        .db
        .query_row(
            "SELECT global_uuid FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=?",
            [id.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    let child = j
        .artifact
        .record()
        .entries
        .iter()
        .find(|e| e.snapshot.key == key("moved-child"))
        .expect("child must have a pending edit");
    let Some(EntityKind::Bookmark(b)) =
        PhiEntity::decode(child.snapshot.projection.as_ref().unwrap())
            .unwrap()
            .kind
    else {
        panic!()
    };
    assert_eq!(value(&b.space_uuid).str(), "default-space");
    assert!(child.snapshot.dependencies.contains(&EntityKey {
        kind: Kind::Space,
        identity: actual.clone()
    }));
    assert!(!child.snapshot.dependencies.contains(&EntityKey {
        kind: Kind::Space,
        identity: b"default-space".to_vec()
    }));
    complete(&mut store, a, &j, 2, 1).unwrap();
    assert_eq!(store.db.query_row("SELECT owner_uuid FROM entity_cursors WHERE kind=3 AND identity=CAST('moved-child' AS BLOB)",[],|r|r.get::<_,Vec<u8>>(0)).unwrap(),actual);
    rename(&mut store, "moved-child", 236);
    // Read-only admission probe: an unavailable old diagnostic owner cannot
    // suppress a child now physically owned by the confirmed destination.
    store.db.execute_batch("BEGIN; UPDATE entity_cursors SET hidden=1 WHERE kind=2 AND identity=CAST('default-space' AS BLOB)").unwrap();
    assert!(snapshot(&store.db, &key("moved-child")).unwrap().is_some());
    store.db.execute_batch("ROLLBACK").unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_publication_waits_for_every_parked_ancestor_even_when_its_direct_parent_is_confirmed() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(
        &mut store,
        &private,
        &proof,
        &[
            arrival(1, &bookmark("ancestor", "", true, 100)),
            arrival(1, &bookmark("parent", "ancestor", true, 100)),
            arrival(1, &bookmark("child", "parent", false, 100)),
        ],
    );
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"parked-ancestor",
            false,
            &[arrival(2, &bookmark("ancestor", "missing", true, 2000))],
        ),
    )
    .unwrap();
    assert!(store.db.query_row("SELECT pending_inbound IS NOT NULL FROM entity_cursors WHERE kind=3 AND identity=CAST('ancestor' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    rename(&mut store, "child", 235);
    assert!(
        snapshot(&store.db, &key("child")).unwrap().is_none(),
        "A confirmed direct parent cannot hide a parked grandparent"
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &bookmark("missing", "", true, 100))],
    );
    assert!(snapshot(&store.db, &key("child")).unwrap().is_some());
    let (a, j) = issue(&mut store, &h, &private, 220);
    assert!(
        j.artifact
            .record()
            .entries
            .iter()
            .any(|e| e.snapshot.key == key("child"))
    );
    complete(&mut store, a, &j, 3, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_ack_after_inflight_subtree_move_keeps_the_current_owner_even_after_deletion() {
    use phi_core::{
        bookmarks::movement::{Destination, MoveRequest, Owner, Parent, Selection},
        commands::CreateSpace,
    };
    for (mapped, deleted) in [(false, false), (false, true), (true, false), (true, true)] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[
                arrival(1, &bookmark("parent", "", true, 100)),
                arrival(1, &bookmark("child", "parent", false, 100)),
            ],
        );
        let create = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([224; 16]),
            expected_revision: None,
            command: Command::CreateSpace(CreateSpace {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                name: "Destination".into(),
                color_hex: "#123456".into(),
                icon_name: "circle".into(),
                root_title: "Bookmarks".into(),
                after: None,
            }),
        };
        let allocate = |store: &mut Store<'_, '_>| {
            let Outcome::SpaceCreated { id, .. } =
                store.execute_at(store.token(), &create, date()).unwrap()
            else {
                panic!()
            };
            id
        };
        let mut target = mapped.then(|| allocate(&mut store));
        rename(&mut store, "child", 235);
        let (a, j) = issue(&mut store, &h, &private, 150);
        assert_eq!(j.artifact.record().entries.len(), 1);
        assert_eq!(j.artifact.record().entries[0].snapshot.key, key("child"));
        if target.is_none() {
            target = Some(allocate(&mut store));
        }
        let id = target.unwrap();
        let actual: Option<Vec<u8>> = store
            .db
            .query_row(
                "SELECT global_uuid FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=?",
                [id.as_str()],
                |r| r.get(0),
            )
            .optional()
            .unwrap();
        assert_eq!(actual.is_some(), mapped);
        let source = Owner {
            profile: LocalProfileId::new("Default".into()).unwrap(),
            space: SpaceRef::Default,
        };
        let movement = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([225; 16]),
            expected_revision: None,
            command: Command::MoveBookmarks(MoveRequest {
                selection: Selection::new(vec![
                    LocalTabId::new(local(&store.db, "parent")).unwrap(),
                ])
                .unwrap(),
                source: source.clone(),
                destination: Destination {
                    owner: Owner {
                        space: SpaceRef::Space(id),
                        ..source
                    },
                    parent: Parent::UseRoot,
                },
                index: None,
            }),
        };
        assert!(matches!(
            store.execute_at(store.token(), &movement, date()).unwrap(),
            Outcome::Changed(_)
        ));
        assert_eq!(store.db.query_row("SELECT owner_uuid FROM entity_cursors WHERE kind=3 AND identity=CAST('child' AS BLOB)",[],|r|r.get::<_,Option<Vec<u8>>>(0)).unwrap(),actual);
        if deleted {
            remove(&mut store, "child");
        }
        complete(&mut store, a, &j, 2, 1).unwrap();
        let current:(Option<Vec<u8>>,bool,bool)=store.db.query_row("SELECT owner_uuid,local_claim IS NOT NULL,pending_delete FROM entity_cursors WHERE kind=3 AND identity=CAST('child' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!(current, (actual, !deleted, deleted));
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
