use super::*;
use crate::data::space_deletion::{
    self, Outcome, Stage,
    local::{self, Decision, Start},
};
use phi_core::sync::space_deletion::RETENTION_MS;
fn seed(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> LocalSpaceId {
    let setting = PhiEntity {
        kind: Some(EntityKind::Setting(wire::SettingEntity {
            values: [(
                "PhiDefaultSpaceUuid".into(),
                SettingValue::string("space-b", 50),
            )]
            .into(),
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode();
    let h = begin(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(
            b"initial",
            false,
            &[
                arrival(1, &profile("account-default", "", 20)),
                arrival(1, &payload("space-a", "A", 20)),
                arrival(1, &payload("space-b", "B", 20)),
                arrival(1, &setting),
            ],
        ),
    )
    .unwrap();
    while store
        .materialize_sync_spaces(store.token(), &h, 1000)
        .unwrap()
        .more
    {}
    LocalSpaceId::new(store.db.query_row("SELECT local_claim FROM entity_cursors WHERE kind=2 AND identity=CAST('space-a' AS BLOB)",[],|r|r.get(0)).unwrap()).unwrap()
}
fn dispatch(store: &mut Store<'_, '_>, id: &LocalSpaceId) -> local::Attempt {
    let Start::Review(a) = store
        .request_local_space_deletion(
            store.token(),
            OperationId::from_bytes([205; 16]),
            id.clone(),
            0,
        )
        .unwrap()
    else {
        panic!()
    };
    let Decision::Dispatch(a) = store
        .finish_local_space_deletion_review(
            a,
            space_deletion::Observation::Present {
                local: id.clone(),
                importing: false,
            },
            0,
        )
        .unwrap()
    else {
        panic!()
    };
    a
}
fn state(store: &Store<'_, '_>) -> (bool, bool, Option<i64>, i64, Option<String>) {
    store.db.query_row("SELECT pending_delete,hidden,deleted_at_ms,delete_rejections,local_claim FROM entity_cursors WHERE kind=2 AND identity=CAST('space-a' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap()
}
fn round(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> sync::Handle {
    let h = begin(store, private, proof);
    finish(store, &h, private, &page(b"local-delete", false, &[])).unwrap();
    h
}
fn delete_arrival(version: u64) -> Vec<u8> {
    let key = EntityKey::from_payload(&payload("space-a", "A", 20)).unwrap();
    entity(&key.tag().unwrap(), version, true, &[])
}
#[test]
fn mapped_local_space_delete_conflict_repull_harvests_version_without_rematerializing() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = seed(&mut store, &private, &proof);
    let a = dispatch(&mut store, &id);
    store
        .finish_local_space_deletion(a, Outcome::Hidden, 0, date())
        .unwrap();
    let h = round(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 210);
    let j = retained(&store, 210);
    assert_eq!(
        complete(&mut store, a, &results(&j, 2, 8)),
        publish::Progress::PullRequired
    );
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"conflict-repull",
            false,
            &[arrival(8, &payload("space-a", "Peer after delete", 100))],
        ),
    )
    .unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT name,visibility FROM spaces WHERE local_id=?",
                [id.as_str()],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            )
            .unwrap(),
        ("A".into(), 1)
    );
    let a = issue(&mut store, &h, &private, 211);
    let j = retained(&store, 211);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.base_server_version,
        8
    );
    complete(&mut store, a, &results(&j, 1, 9));
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"late-live",
            false,
            &[arrival(10, &payload("space-a", "Never resurrect", 200))],
        ),
    )
    .unwrap();
    assert_eq!(state(&store), (false, true, Some(0), 0, None));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn mapped_local_space_delete_flags_require_exact_applied_owner_and_completion_stamp() {
    for update in [
        "delete_decided_at=delete_decided_at+1",
        "pending_delete=0",
        "deleted_before_publish=1",
        "delete_rejections=3",
        "local_claim='forged'",
        "pending_tombstone=1",
        "delete_rejections=1",
        "pending_delete=0,hidden=1,deleted_at_ms=0,server_payload=NULL,server_provenance=NULL,reconciled_payload=NULL,reconciled_provenance=NULL",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let id = seed(&mut store, &private, &proof);
        let a = dispatch(&mut store, &id);
        store
            .finish_local_space_deletion(a, Outcome::Hidden, 0, date())
            .unwrap();
        store.db.execute(&format!("UPDATE entity_cursors SET {update} WHERE kind=2 AND identity=CAST('space-a' AS BLOB)"),[]).unwrap();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{update}");
    }
}
#[test]
fn mapped_local_space_delete_refused_arrival_during_unknown_can_be_superseded_without_rebinding() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = seed(&mut store, &private, &proof);
    let a = dispatch(&mut store, &id);
    let mut agent = PhiEntity::decode(&payload("space-a", "Agent", 40)).unwrap();
    let Some(EntityKind::Space(s)) = &mut agent.kind else {
        panic!()
    };
    s.icon_name = Some(SettingValue::string("emoji:1F916", 40));
    s.color_hex = Some(SettingValue::string("#5856D6", 40));
    assert!(phi_core::merge::space_refuses(s));
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"refused", false, &[arrival(2, &agent.encode())]),
    )
    .unwrap();
    assert!(store.db.query_row("SELECT refused FROM entity_cursors WHERE kind=2 AND identity=CAST('space-a' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"allowed",
            false,
            &[arrival(3, &payload("space-a", "User after refusal", 60))],
        ),
    )
    .unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT name FROM spaces WHERE local_id=?",
                [id.as_str()],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "A"
    );
    store
        .finish_local_space_deletion(a, Outcome::NotHidden, 0, date())
        .unwrap();
    let h = round(&mut store, &private, &proof);
    while store
        .materialize_sync_spaces(store.token(), &h, 1000)
        .unwrap()
        .more
    {}
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT name FROM spaces WHERE local_id=?",
                [id.as_str()],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "User after refusal"
    );
    // A terminal refusal proves no native deletion; subsequent model changes
    // must not be constrained by the old request's captured incarnation.
    store
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE spaces SET created_at=? WHERE local_id=?",
                params![TimestampValue(date()), id.as_str()],
            )?;
            Ok(())
        })
        .unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn mapped_local_space_delete_remote_tombstone_reuses_exact_local_window_receipt() {
    for before in [true, false] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let id = seed(&mut store, &private, &proof);
        let a = dispatch(&mut store, &id);
        if before {
            let h = begin(&mut store, &private, &proof);
            finish(
                &mut store,
                &h,
                &private,
                &page(b"remote-delete", false, &[delete_arrival(2)]),
            )
            .unwrap();
            assert_eq!(
                state(&store),
                (false, false, None, 0, Some(id.as_str().into()))
            );
        }
        store
            .finish_local_space_deletion(a, Outcome::Hidden, 0, date())
            .unwrap();
        if !before {
            let h = begin(&mut store, &private, &proof);
            finish(
                &mut store,
                &h,
                &private,
                &page(b"remote-delete", false, &[delete_arrival(2)]),
            )
            .unwrap();
        }
        let s = state(&store);
        assert!(!s.0 && s.1 && s.2.is_some() && s.4.is_none());
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM host_effects WHERE kind=5", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap(),
            0
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM unreadable_arrivals WHERE reason=5 AND disposition=7",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
#[test]
fn mapped_local_space_delete_retention_is_strict_and_validates_trimmed_identity_on_reopen() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = seed(&mut store, &private, &proof);
    let a = dispatch(&mut store, &id);
    store
        .finish_local_space_deletion(a, Outcome::Hidden, 0, date())
        .unwrap();
    let h = round(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 210);
    let j = retained(&store, 210);
    complete(&mut store, a, &results(&j, 1, 2));
    let h = round(&mut store, &private, &proof);
    assert_eq!(
        store
            .sweep_sync_space_retention(store.token(), &h, RETENTION_MS)
            .unwrap()
            .purged,
        0
    );
    let h = round(&mut store, &private, &proof);
    assert_eq!(
        store
            .sweep_sync_space_retention(store.token(), &h, RETENTION_MS + 1)
            .unwrap()
            .purged,
        1
    );
    assert!(sync::metadata::space_retention::absent(&store.db, id.as_str()).unwrap());
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM host_effects WHERE kind=6 AND format_version=2",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    store.db.execute_batch("SAVEPOINT corrupt_unpublished; UPDATE entity_cursors SET deleted_before_publish=1 WHERE kind=2 AND identity=CAST('space-a' AS BLOB)").unwrap();
    assert!(sync::validate(&store.db).is_err());
    store
        .db
        .execute_batch("ROLLBACK TO corrupt_unpublished; RELEASE corrupt_unpublished")
        .unwrap();
    store.db.execute("UPDATE entity_cursors SET server_version=99 WHERE kind=2 AND identity=CAST('space-a' AS BLOB)",[]).unwrap();
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_err());
}
#[test]
fn mapped_local_space_delete_unpublished_binding_does_not_fabricate_a_server_identity() {
    for withdrawn in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let id = seed(&mut store, &private, &proof);
        store.commit_lifecycle(|db|{db.execute("UPDATE entity_cursors SET server_id=NULL,server_version=0,server_payload=NULL,server_provenance=NULL WHERE kind=2 AND identity=CAST('space-a' AS BLOB)",[])?;Ok(())}).unwrap();
        assert!(matches!(
            store.request_local_space_deletion(
                store.token(),
                OperationId::from_bytes([204; 16]),
                id.clone(),
                0
            ),
            Err(Error::RecoveryRequired)
        ));
        store
            .commit_lifecycle(|db| {
                db.execute(
                    "DELETE FROM entity_cursors WHERE kind=2 AND identity=CAST('space-a' AS BLOB)",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            store.request_local_space_deletion(
                store.token(),
                OperationId::from_bytes([204; 16]),
                id.clone(),
                0
            ),
            Err(Error::RecoveryRequired)
        ));
        // Build an independent unpublished-mapping fixture, with no remote or
        // prepared-request history for this identity. Runtime never deletes it.
        let key = EntityKey::from_payload(&payload("space-a", "A", 20)).unwrap();
        store
            .commit_lifecycle(|db| {
                db.execute(
                    "DELETE FROM unreadable_arrivals WHERE tag_hash=?",
                    [key.tag().unwrap()],
                )?;
                Ok(())
            })
            .unwrap();
        if withdrawn {
            use phi_core::sync::prepared::{Artifact, Context, Snapshot};
            let state = store.sync_state(store.token()).unwrap().unwrap();
            let batch = BatchId::from_bytes([211; 16]);
            let reservation = journal::Journal::new(
                Artifact::prepare(
                    Context {
                        store: store.token.store,
                        batch,
                        request: OperationId::from_bytes([212; 16]),
                        parent: None,
                        security_generation: store.token.security,
                        enrollment_epoch: state.enrollment_epoch,
                    },
                    vec![Snapshot {
                        key: key.clone(),
                        local_claim: Some(id.as_str().into()),
                        projection: Some(payload("space-a", "A", 20)),
                        local_revision: header(&store.db).unwrap().0,
                        base_server_id: None,
                        base_server_version: 0,
                        scope_generation: None,
                        deleted: false,
                        dependencies: vec![],
                    }],
                    state.birthday.as_deref().unwrap(),
                    "current-device",
                    &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
                )
                .unwrap(),
            );
            store
                .commit_lifecycle(|db| {
                    journal::insert(db, &reservation, |_| Ok(()))?;
                    journal::withdraw_unsent(db, batch, |_| Ok(()))
                })
                .unwrap();
        }
        let a = dispatch(&mut store, &id);
        store
            .finish_local_space_deletion(a, Outcome::Hidden, 0, date())
            .unwrap();
        assert_eq!(state(&store), (false, true, Some(1123), 0, None));
        assert_eq!(store.db.query_row("SELECT server_id,server_version,deleted_before_publish FROM entity_cursors WHERE kind=2 AND identity=CAST('space-a' AS BLOB)",[],|r|Ok((r.get::<_,Option<String>>(0)?,r.get::<_,i64>(1)?,r.get::<_,bool>(2)?))).unwrap(),(None,0,true));
        let h = round(&mut store, &private, &proof);
        assert_eq!(
            store
                .sweep_sync_space_retention(store.token(), &h, RETENTION_MS + 1124)
                .unwrap()
                .purged,
            1
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
#[test]
fn mapped_local_space_delete_receipt_and_cursor_roll_back_or_commit_together() {
    for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let id = seed(&mut store, &private, &proof);
        let a = dispatch(&mut store, &id);
        store.failure = Some(failure);
        assert!(
            store
                .finish_local_space_deletion(a, Outcome::Hidden, 0, date())
                .is_err()
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        match store
            .lookup_local_space_deletion(store.token(), OperationId::from_bytes([205; 16]), 0)
            .unwrap()
        {
            local::Work::Lookup(a) => {
                assert!(failure != Failure::Commit);
                assert_eq!(
                    state(&store),
                    (false, false, None, 0, Some(id.as_str().into()))
                );
                store
                    .finish_local_space_deletion(a, Outcome::Hidden, 0, date())
                    .unwrap();
            }
            local::Work::Done(op) => {
                assert_eq!(failure, Failure::Commit);
                assert_eq!(op.stage, Stage::Applied);
            }
        }
        assert_eq!(state(&store), (true, false, None, 0, None));
    }
}
#[test]
fn mapped_local_space_delete_unknown_publication_reopens_exactly_then_commits_tombstone() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = seed(&mut store, &private, &proof);
    let a = dispatch(&mut store, &id);
    assert_eq!(
        store
            .finish_local_space_deletion(a, Outcome::Hidden, 0, date())
            .unwrap()
            .stage,
        Stage::Applied
    );
    assert_eq!(state(&store), (true, false, None, 0, None));
    let h = round(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 210);
    let exact = a.body().to_vec();
    let j = retained(&store, 210);
    assert_eq!(j.artifact.record().entries.len(), 1);
    let s = &j.artifact.record().entries[0].snapshot;
    assert!(s.deleted);
    assert_eq!(s.key.kind, Kind::Space);
    assert_eq!(s.key.identity, b"space-a");
    store.fail_sync_commit(a).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = round(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 211);
    assert_eq!(a.body(), exact);
    complete(&mut store, a, &results(&j, 1, 2));
    assert_eq!(state(&store), (false, true, Some(0), 0, None));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT visibility FROM spaces WHERE local_id=?",
                [id.as_str()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn mapped_local_space_delete_three_processed_invalids_finalize_without_live_repair() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = seed(&mut store, &private, &proof);
    let a = dispatch(&mut store, &id);
    store
        .finish_local_space_deletion(a, Outcome::Hidden, 0, date())
        .unwrap();
    for i in 0..3 {
        let h = round(&mut store, &private, &proof);
        let a = issue(&mut store, &h, &private, 210 + i);
        let j = retained(&store, 210 + i);
        assert_eq!(
            complete(&mut store, a, &results(&j, 4, 0)),
            publish::Progress::RetryLater
        );
        assert_eq!(
            state(&store),
            (i < 2, i == 2, (i == 2).then_some(0), i64::from(i + 1), None)
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM live_rejections WHERE kind=2",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
    }
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn mapped_local_space_delete_parks_remote_edit_until_refusal_or_uses_its_version_for_delete() {
    for outcome in [Outcome::NotHidden, Outcome::Hidden] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let id = seed(&mut store, &private, &proof);
        let a = dispatch(&mut store, &id);
        let next = payload("space-a", "Newer peer name", 40);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"race", false, &[arrival(8, &next)]),
        )
        .unwrap();
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT name FROM spaces WHERE local_id=?",
                    [id.as_str()],
                    |r| r.get::<_, String>(0)
                )
                .unwrap(),
            "A"
        );
        assert_eq!(store.db.query_row("SELECT server_version FROM entity_cursors WHERE kind=2 AND identity=CAST('space-a' AS BLOB)",[],|r|r.get::<_,i64>(0)).unwrap(),8);
        store
            .finish_local_space_deletion(a, outcome, 0, date())
            .unwrap();
        let h = round(&mut store, &private, &proof);
        while store
            .materialize_sync_spaces(store.token(), &h, 1000)
            .unwrap()
            .more
        {}
        if outcome == Outcome::NotHidden {
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT name FROM spaces WHERE local_id=?",
                        [id.as_str()],
                        |r| r.get::<_, String>(0)
                    )
                    .unwrap(),
                "Newer peer name"
            );
        } else {
            let a = issue(&mut store, &h, &private, 210);
            let j = retained(&store, 210);
            assert_eq!(
                j.artifact.record().entries[0].snapshot.base_server_version,
                8
            );
            store.fail_sync_commit(a).unwrap();
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
