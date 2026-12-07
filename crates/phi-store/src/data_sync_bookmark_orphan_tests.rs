//! Confirmed dead ownership is distinct from unavailable or unknown ownership.
use super::*;
use crate::data::space_deletion::{Decision, Observation, Outcome as HideOutcome};
use phi_core::ids::SpaceUuid;

pub(super) fn owned(id: &str, parent: &str, owner: &str, folder: bool) -> Vec<u8> {
    let mut e = PhiEntity::decode(&bookmark(id, parent, folder, 100)).unwrap();
    let Some(EntityKind::Bookmark(b)) = &mut e.kind else {
        panic!()
    };
    b.space_uuid = Some(SettingValue::string(owner, 100));
    e.encode()
}
pub(super) fn ordinary_space() -> Vec<u8> {
    let mut e = PhiEntity::decode(&space()).unwrap();
    let Some(EntityKind::Space(s)) = &mut e.kind else {
        panic!()
    };
    s.space_uuid = "dying-space".into();
    s.profile_uuid = Some(SettingValue::string("account-default", 10));
    e.encode()
}
pub(super) fn stage(store: &mut Store<'_, '_>, h: &sync::Handle, private: &DevicePrivateKey) {
    let key = EntityKey::from_payload(&ordinary_space()).unwrap();
    finish(
        store,
        h,
        private,
        &page(
            b"space-staged",
            false,
            &[entity(&key.tag().unwrap(), 2, true, &[])],
        ),
    )
    .unwrap();
}
pub(super) fn hide(store: &mut Store<'_, '_>, h: &sync::Handle) {
    let r = store
        .begin_sync_space_hide(
            store.token(),
            h,
            OperationId::from_bytes([231; 16]),
            SpaceUuid::new("dying-space".into()).unwrap(),
            0,
        )
        .unwrap();
    let observed = Observation::Present {
        local: r.local().clone(),
        importing: false,
    };
    let Decision::Dispatch(a) = store
        .finish_sync_space_hide_review(r, observed, 0, 1000)
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_sync_space_hide(a, HideOutcome::Hidden, 0, 1000)
        .unwrap();
}
fn discarded(db: &Connection, id: &str, version: i64) {
    let actual:(bool,bool,bool,bool,i64,Option<Vec<u8>>)=db.query_row("SELECT deleted_at_ms IS NOT NULL,pending_inbound IS NULL,server_payload IS NULL,reconciled_payload IS NULL,server_version,owner_uuid FROM entity_cursors WHERE kind=3 AND identity=?",[id.as_bytes()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).unwrap();
    assert_eq!(
        actual,
        (
            true,
            true,
            true,
            true,
            version,
            Some(b"dying-space".to_vec())
        ),
        "{id}"
    );
    assert!(
        !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE sync_uuid=?)",
            [id.as_bytes()],
            |r| r.get::<_, bool>(0)
        )
        .unwrap()
    );
}

pub(super) fn dead_space(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) {
    let h = begin(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(b"owner", true, &[arrival(1, &ordinary_space())]),
    )
    .unwrap();
    stage(store, &h, private);
    hide(store, &h);
}

#[test]
fn dead_space_does_not_discard_a_still_claimed_bookmark_or_authorize_its_new_parent() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    let payload = owned("retained", "", "dying-space", true);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"live",
            true,
            &[arrival(1, &ordinary_space()), arrival(1, &payload)],
        ),
    )
    .unwrap();
    let old = cursor(&store.db, "retained");
    let row = local(&store.db, "retained");
    stage(&mut store, &h, &private);
    hide(&mut store, &h);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"held",
            false,
            &[
                arrival(2, &payload),
                arrival(1, &owned("waiting", "retained", "dying-space", false)),
            ],
        ),
    )
    .unwrap();
    assert_eq!(local(&store.db, "retained"), row);
    assert_eq!(cursor(&store.db, "retained"), old);
    assert!(cursor(&store.db, "waiting").2.is_some());
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=19",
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
fn bookmark_dead_owner_disposition_and_page_are_atomic_at_every_reached_boundary() {
    let mut visited = 0;
    for failure in [
        Failure::SyncPage(0),
        Failure::SyncPage(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ]
    .into_iter()
    .chain((0..32).map(Failure::SyncBookmark))
    {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        dead_space(&mut store, &private, &proof);
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        store.failure = Some(failure);
        let result = finish(
            &mut store,
            &h,
            &private,
            &page(
                b"discarded",
                false,
                &[
                    arrival(1, &owned("parent", "", "dying-space", true)),
                    arrival(1, &owned("child", "parent", "stale-space", false)),
                ],
            ),
        );
        let exhausted = matches!(failure, Failure::SyncBookmark(_)) && result.is_ok();
        if !exhausted {
            assert_eq!(
                result,
                Err(if failure == Failure::Commit {
                    Error::CommitOutcomeUnknown
                } else {
                    Error::Storage(None)
                }),
                "{failure:?}"
            );
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        if exhausted || failure == Failure::Commit {
            discarded(&store.db, "parent", 1);
            discarded(&store.db, "child", 1);
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT count(*) FROM lifecycle_journals WHERE kind=19",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                2
            );
            assert_eq!(
                store.sync_state(store.token()).unwrap().unwrap().marker,
                Some(b"discarded".to_vec())
            );
        } else {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        if exhausted {
            assert!(visited >= 4);
            return;
        }
        if matches!(failure, Failure::SyncBookmark(_)) {
            visited += 1;
        }
    }
    panic!("Discard callback enumeration did not terminate");
}

#[test]
fn bookmark_dead_owner_history_refuses_missing_tampered_and_rehashed_wrong_route_evidence() {
    for case in 0..6 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        dead_space(&mut store, &private, &proof);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"discard",
                false,
                &[arrival(1, &owned("orphan", "", "dying-space", false))],
            ),
        )
        .unwrap();
        drop(store);
        let db = f.connection();
        match case {
            0 => {
                db.execute("DELETE FROM lifecycle_journals WHERE kind=19", [])
                    .unwrap();
            }
            1 => {
                db.execute(
                    "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=19",
                    [],
                )
                .unwrap();
            }
            2 => {
                db.execute(
                    "UPDATE lifecycle_journals SET expected_revision=0 WHERE kind=19",
                    [],
                )
                .unwrap();
            }
            3 => {
                db.execute("UPDATE entity_cursors SET owner_uuid=CAST('wrong-owner' AS BLOB) WHERE kind=3 AND identity=CAST('orphan' AS BLOB)", []).unwrap();
            }
            4 => {
                db.execute("UPDATE entity_cursors SET server_version=server_version+1 WHERE kind=3 AND identity=CAST('orphan' AS BLOB)", []).unwrap();
            }
            5 => {
                let mut evidence: Vec<u8> = db
                    .query_row(
                        "SELECT evidence FROM lifecycle_journals WHERE kind=19",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                let mut at = b"phi-bookmark-dead-owner-v1\0".len() + 16 + 8 * 4;
                for _ in 0..4 {
                    let n = u64::from_be_bytes(evidence[at..at + 8].try_into().unwrap()) as usize;
                    at += 8 + n;
                }
                assert_eq!(evidence[at], 0);
                evidence[at] = 2;
                evidence.splice(at + 1..at + 1, 1000_i64.to_be_bytes());
                let digest: [u8; 32] = Sha256::digest(&evidence).into();
                db.execute("UPDATE lifecycle_journals SET operation_uuid=?,evidence=?,decision_digest=? WHERE kind=19", params![&digest[..16],evidence,&digest[..]]).unwrap();
            }
            _ => unreachable!(),
        }
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
        drop(db);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "case {case}");
        assert_eq!(f.scan(), before, "case {case}");
    }
}

#[test]
fn bookmark_dead_owner_history_survives_cleanup_without_reacquiring_old_authority() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    dead_space(&mut store, &private, &proof);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"discard",
            false,
            &[arrival(1, &owned("orphan", "", "dying-space", false))],
        ),
    )
    .unwrap();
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
    store.retire_local_sync_metadata(store.token(), op).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=19",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM entity_cursors WHERE kind=3",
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
fn purged_space_keeps_bookmark_discard_versions_and_late_descendant_history() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    dead_space(&mut store, &private, &proof);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"discard",
            false,
            &[
                arrival(2, &owned("orphan", "", "dying-space", true)),
                arrival(1, &space()),
            ],
        ),
    )
    .unwrap();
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
    assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=3 AND identity=CAST('orphan' AS BLOB))",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"late",
            true,
            &[
                arrival(1, &owned("orphan", "", "default-space", true)),
                arrival(1, &owned("late", "orphan", "stale-space", false)),
            ],
        ),
    )
    .unwrap();
    discarded(&store.db, "late", 1);
    assert!(
        !store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE sync_uuid=CAST('orphan' AS BLOB))",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"newer",
            false,
            &[arrival(3, &owned("orphan", "", "default-space", true))],
        ),
    )
    .unwrap();
    assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND deleted_at_ms IS NULL AND server_version=3 FROM entity_cursors WHERE kind=3 AND identity=CAST('orphan' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn dead_space_descendant_of_a_local_pending_delete_retains_original_parent_decision() {
    use phi_core::bookmarks::{
        deletion::DeleteRequest,
        movement::{Owner, Selection},
    };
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
            b"parent",
            true,
            &[
                arrival(1, &ordinary_space()),
                arrival(1, &owned("parent", "", "dying-space", true)),
            ],
        ),
    )
    .unwrap();
    let space_id: String = store
        .db
        .query_row(
            "SELECT local_ref_id FROM space_mappings WHERE global_uuid=CAST('dying-space' AS BLOB)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let request = Request {
        operation: OperationId::from_bytes([232; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command: Command::DeleteBookmarks(DeleteRequest {
            selection: Selection::new(vec![LocalTabId::new(local(&store.db, "parent")).unwrap()])
                .unwrap(),
            owner: Owner {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                space: SpaceRef::Space(LocalSpaceId::new(space_id).unwrap()),
            },
        }),
    };
    store.execute_at(store.token(), &request, date()).unwrap();
    let decision:i64=store.db.query_row("SELECT delete_decided_at FROM entity_cursors WHERE kind=3 AND identity=CAST('parent' AS BLOB)",[],|r|r.get(0)).unwrap();
    stage(&mut store, &h, &private);
    hide(&mut store, &h);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"child",
            false,
            &[arrival(1, &owned("child", "parent", "stale-space", false))],
        ),
    )
    .unwrap();
    discarded(&store.db, "child", 1);
    assert!(store.db.query_row("SELECT pending_delete=1 AND delete_decided_at=? FROM entity_cursors WHERE kind=3 AND identity=CAST('parent' AS BLOB)",[decision],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_unknown_and_staged_space_park_then_confirmed_death_discards_without_redelivery() {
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
        &page(b"owner", true, &[arrival(1, &ordinary_space())]),
    )
    .unwrap();
    stage(&mut store, &h, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"held",
            false,
            &[
                arrival(1, &owned("orphan", "", "dying-space", true)),
                arrival(1, &owned("unknown", "", "unknown-space", false)),
            ],
        ),
    )
    .unwrap();
    assert!(cursor(&store.db, "orphan").2.is_some());
    assert!(cursor(&store.db, "unknown").2.is_some());
    hide(&mut store, &h);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"discarded", false, &[])).unwrap();
    discarded(&store.db, "orphan", 1);
    assert!(cursor(&store.db, "unknown").2.is_some());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_dead_owner_propagates_through_out_of_order_and_later_descendants_but_allows_newer_move_out()
 {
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
            b"owners",
            true,
            &[arrival(1, &ordinary_space()), arrival(1, &space())],
        ),
    )
    .unwrap();
    stage(&mut store, &h, &private);
    hide(&mut store, &h);
    let h = begin(&mut store, &private, &proof);
    let parent = owned("dead-parent", "", "dying-space", true);
    let child = owned("dead-child", "dead-parent", "stale-space", true);
    let parent_arrival = arrival(1, &parent);
    let child_arrival = arrival(1, &child);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"dead-tree",
            false,
            &[child_arrival.clone(), parent_arrival.clone()],
        ),
    )
    .unwrap();
    discarded(&store.db, "dead-parent", 1);
    discarded(&store.db, "dead-child", 1);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"later-child",
            false,
            &[
                parent_arrival,
                child_arrival,
                arrival(1, &owned("late", "dead-child", "stale-space", false)),
            ],
        ),
    )
    .unwrap();
    discarded(&store.db, "late", 1);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"moved-out",
            false,
            &[arrival(2, &owned("dead-parent", "", "default-space", true))],
        ),
    )
    .unwrap();
    assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND deleted_at_ms IS NULL AND server_version=2 FROM entity_cursors WHERE kind=3 AND identity=CAST('dead-parent' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
