//! Owner retention can precede a child cursor completion window.
use super::*;
use phi_core::sync::space_deletion::RETENTION_MS;

#[test]
fn bookmark_younger_terminal_cursor_survives_older_owner_purge_as_history() {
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
            arrival(1, &orphan_tests::ordinary_space()),
            arrival(1, &orphan_tests::owned("removed", "", "dying-space", true)),
        ],
    );
    remove(&mut store, "removed");
    let h = begin(&mut store, &private, &proof);
    orphan_tests::stage(&mut store, &h, &private);
    orphan_tests::hide(&mut store, &h);
    let h = begin(&mut store, &private, &proof);
    let monotonic_ms = store.sync_session.observed_time();
    let attempt = store.issue_sync_pull(store.token(), &h).unwrap();
    let body = page(
        b"younger-child-completion",
        false,
        &[entity(&key("removed").tag().unwrap(), 2, true, &[])],
    );
    store
        .finish_sync_pull(
            attempt,
            HttpResponse {
                headers: &[],
                received: ReceivedAt {
                    wall_ms: 2000,
                    monotonic_ms,
                },
                status: 200,
                body: &body,
            },
            &private,
        )
        .unwrap();
    let wall = 1001 + RETENTION_MS;
    assert_eq!(
        store
            .sweep_sync_bookmark_cursor_retention(store.token(), &h, wall)
            .unwrap()
            .expired,
        0
    );
    assert_eq!(
        store
            .sweep_sync_space_retention(store.token(), &h, wall)
            .unwrap()
            .purged,
        1
    );
    assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=3 AND identity=CAST('removed' AS BLOB))",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    drain(
        &mut store,
        &private,
        &proof,
        &[entity(&key("removed").tag().unwrap(), 2, true, &[])],
    );
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(3, &bookmark("removed", "", true, 300))],
    );
    assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND server_version=3 AND owner_uuid=CAST('default-space' AS BLOB) FROM entity_cursors WHERE kind=3 AND identity=CAST('removed' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

fn hidden(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> sync::Handle {
    let h = begin(store, private, proof);
    orphan_tests::stage(store, &h, private);
    orphan_tests::hide(store, &h);
    h
}
fn purge(store: &mut Store<'_, '_>, h: &sync::Handle) -> sync::metadata::space_retention::Progress {
    store
        .sweep_sync_space_retention(store.token(), h, 1001 + RETENTION_MS)
        .unwrap()
}
fn absent(store: &Store<'_, '_>, id: &str) {
    assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=3 AND identity=?) OR EXISTS(SELECT 1 FROM tab_rows WHERE sync_uuid=?)",params![id.as_bytes(),id.as_bytes()],|r|r.get::<_,bool>(0)).unwrap(),"{id}");
}
fn move_to_dead_owner(store: &mut Store<'_, '_>, id: &str, op: u8) {
    use phi_core::bookmarks::movement::{Destination, MoveRequest, Owner, Parent, Selection};
    let local = local(&store.db, id);
    let (profile,space):(String,String)=store.db.query_row("SELECT s.profile_id,s.local_id FROM spaces s JOIN space_mappings m ON m.local_ref_kind=1 AND m.local_ref_id=s.local_id WHERE m.global_uuid=CAST('dying-space' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
    let source = Owner {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: SpaceRef::Default,
    };
    let r = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([op; 16]),
        expected_revision: None,
        command: Command::MoveBookmarks(MoveRequest {
            selection: Selection::new(vec![LocalTabId::new(local).unwrap()]).unwrap(),
            source,
            destination: Destination {
                owner: Owner {
                    profile: LocalProfileId::new(profile).unwrap(),
                    space: SpaceRef::Space(LocalSpaceId::new(space).unwrap()),
                },
                parent: Parent::UseRoot,
            },
            index: None,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &r, date()).unwrap(),
        Outcome::Changed(_)
    ));
}

#[test]
fn bookmark_owner_purge_keeps_live_pending_rejected_and_accepted_history_without_old_replay() {
    for state in [-1i32, 0, 1, 3, 4] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let old = arrival(1, &orphan_tests::owned("removed", "", "dying-space", true));
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &orphan_tests::ordinary_space()), old.clone()],
        );
        if state >= 0 {
            remove(&mut store, "removed");
        }
        let stamp:Option<i64>=store.db.query_row("SELECT delete_decided_at FROM entity_cursors WHERE kind=3 AND identity=CAST('removed' AS BLOB)",[],|r|r.get(0)).unwrap();
        if state > 0 {
            for n in 0..if state == 4 { 1 } else { state } {
                let h = drain(&mut store, &private, &proof, &[]);
                let (a, j) = issue(&mut store, &h, &private, 150 + n as u8 * 5);
                complete(&mut store, a, &j, 2, if state == 4 { 1 } else { 4 }).unwrap();
            }
        }
        let h = hidden(&mut store, &private, &proof);
        assert_eq!(purge(&mut store, &h).purged, 1);
        absent(&store, "removed");
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM lifecycle_journals WHERE kind=23",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        drain(&mut store, &private, &proof, std::slice::from_ref(&old));
        absent(&store, "removed");
        // A late child must inherit the dead containing owner, not its diagnostic default Space.
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &bookmark("late-child", "removed", false, 100))],
        );
        assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows WHERE sync_uuid=CAST('late-child' AS BLOB))",[],|r|r.get::<_,bool>(0)).unwrap());
        let child:(Option<i64>,Option<Vec<u8>>,Option<Vec<u8>>)=store.db.query_row("SELECT deleted_at_ms,owner_uuid,pending_owner_uuid FROM entity_cursors WHERE kind=3 AND identity=CAST('late-child' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert!(
            child.0.is_some() && child.1.as_deref() == Some(b"dying-space"),
            "state {state}: {child:?}"
        );
        // Explicit newer content and location can reconstruct outside the dead Space.
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(
                3,
                &bookmark("removed", "", true, stamp.unwrap_or(1000) + 1000),
            )],
        );
        assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND pending_delete=0 AND delete_rejections=0 AND owner_uuid=CAST('default-space' AS BLOB) FROM entity_cursors WHERE kind=3 AND identity=CAST('removed' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap(),"{state}");
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn bookmark_owner_purge_withdraws_unsent_mixed_request_but_unknown_transport_defers_space() {
    for unknown in [false, true] {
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
                arrival(1, &orphan_tests::ordinary_space()),
                arrival(1, &orphan_tests::owned("removed", "", "dying-space", false)),
                arrival(1, &bookmark("peer", "", false, 100)),
            ],
        );
        rename(&mut store, "removed", 235);
        rename(&mut store, "peer", 236);
        let h = drain(&mut store, &private, &proof, &[]);
        let (p, j) = claim_tests::initial_preparation(&mut store, &h, &private);
        assert_eq!(j.artifact.record().entries.len(), 2);
        if unknown {
            let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
            store.fail_sync_commit(a).unwrap();
        } else {
            drop(p);
        }
        let h = hidden(&mut store, &private, &proof);
        let progress = purge(&mut store, &h);
        assert_eq!(
            (progress.purged, progress.deferred),
            if unknown { (0, 1) } else { (1, 0) }
        );
        if unknown {
            assert!(store.db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows WHERE sync_uuid=CAST('removed' AS BLOB))",[],|r|r.get::<_,bool>(0)).unwrap());
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
            let proof = fresh(&mut store, &private);
            let h = drain(&mut store, &private, &proof, &[]);
            let (a, recovered) = issue(&mut store, &h, &private, 225);
            assert_eq!(recovered.artifact.record(), j.artifact.record());
            complete(&mut store, a, &recovered, 2, 1).unwrap();
            let h = drain(&mut store, &private, &proof, &[]);
            assert_eq!(purge(&mut store, &h).purged, 1);
        } else {
            let withdrawn = journal::read(&store.db, j.artifact.record().context.batch)
                .unwrap()
                .unwrap();
            assert_eq!(withdrawn.status, journal::Status::WithdrawnUnsent);
            assert_eq!(withdrawn.artifact.record(), j.artifact.record());
            let h = drain(&mut store, &private, &proof, &[]);
            let (a, peer) = issue(&mut store, &h, &private, 225);
            assert_eq!(peer.artifact.record().entries.len(), 1);
            assert_eq!(peer.artifact.record().entries[0].snapshot.key, key("peer"));
            complete(&mut store, a, &peer, 2, 1).unwrap();
        }
        absent(&store, "removed");
        assert!(
            store
                .db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE sync_uuid=CAST('peer' AS BLOB))",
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
fn bookmark_owner_purge_cannot_release_a_pending_childs_old_parent_in_another_space() {
    for rejected in [0, 3] {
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
                arrival(1, &orphan_tests::ordinary_space()),
                arrival(1, &orphan_tests::owned("anchor", "", "dying-space", true)),
                arrival(1, &bookmark("parent", "", true, 100)),
                arrival(1, &bookmark("child", "parent", false, 100)),
            ],
        );
        move_to_dead_owner(&mut store, "child", 234);
        let owner:Vec<u8>=store.db.query_row("SELECT owner_uuid FROM entity_cursors WHERE kind=3 AND identity=CAST('child' AS BLOB)",[],|r|r.get(0)).unwrap();
        assert_eq!(owner, b"dying-space", "after movement");
        remove(&mut store, "child");
        let owner:Vec<u8>=store.db.query_row("SELECT owner_uuid FROM entity_cursors WHERE kind=3 AND identity=CAST('child' AS BLOB)",[],|r|r.get(0)).unwrap();
        assert_eq!(owner, b"dying-space", "after local removal");
        for n in 0..rejected {
            let h = drain(&mut store, &private, &proof, &[]);
            let (a, j) = issue(&mut store, &h, &private, 150 + n * 5);
            complete(&mut store, a, &j, 1, 4).unwrap();
        }
        remove_at(&mut store, "parent", 237);
        let h = hidden(&mut store, &private, &proof);
        assert_eq!(purge(&mut store, &h).purged, 1);
        absent(&store, "child");
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = drain(&mut store, &private, &proof, &[]);
        if rejected == 0 {
            assert!(snapshot(&store.db, &key("parent")).unwrap().is_none());
            drain(
                &mut store,
                &private,
                &proof,
                &[revival_tests::death("child", 2)],
            );
            let h = drain(&mut store, &private, &proof, &[]);
            let (a, j) = issue(&mut store, &h, &private, 225);
            assert_eq!(j.artifact.record().entries[0].snapshot.key, key("parent"));
            complete(&mut store, a, &j, 2, 1).unwrap();
        } else {
            let (a, j) = issue(&mut store, &h, &private, 225);
            assert_eq!(j.artifact.record().entries[0].snapshot.key, key("parent"));
            assert_eq!(
                store
                    .bookmark_deletion_warnings(store.token(), None)
                    .unwrap()
                    .warnings[0]
                    .rejected_descendants,
                1
            );
            complete(&mut store, a, &j, 2, 1).unwrap();
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn bookmark_owner_purge_preserves_a_withdrawn_first_identity_without_fabricating_acceptance() {
    use phi_core::bookmarks::movement::{Owner, Parent};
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
            arrival(1, &orphan_tests::ordinary_space()),
            arrival(1, &orphan_tests::owned("anchor", "", "dying-space", true)),
        ],
    );
    let (profile,space):(String,String)=store.db.query_row("SELECT s.profile_id,s.local_id FROM spaces s JOIN space_mappings m ON m.local_ref_kind=1 AND m.local_ref_id=s.local_id WHERE m.global_uuid=CAST('dying-space' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
    let mut r = super::super::super::super::bookmark_creation::command();
    r.expected_revision = None;
    r.operation = OperationId::from_bytes([234; 16]);
    let Command::CreateBookmark(b) = &mut r.command else {
        panic!()
    };
    b.destination.owner = Owner {
        profile: LocalProfileId::new(profile).unwrap(),
        space: SpaceRef::Space(LocalSpaceId::new(space).unwrap()),
    };
    b.destination.parent = Parent::UseRoot;
    store.execute_at(store.token(), &r, date()).unwrap();
    let h = drain(&mut store, &private, &proof, &[]);
    let (p, j) = claim_tests::initial_preparation(&mut store, &h, &private);
    let sent = &j.artifact.record().entries[0].snapshot;
    assert_eq!(sent.base_server_id, None);
    let id = String::from_utf8(sent.key.identity.clone()).unwrap();
    drop(p);
    let h = hidden(&mut store, &private, &proof);
    assert_eq!(purge(&mut store, &h).purged, 1);
    absent(&store, &id);
    assert_eq!(
        journal::read(&store.db, j.artifact.record().context.batch)
            .unwrap()
            .unwrap()
            .status,
        journal::Status::WithdrawnUnsent
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    drain(&mut store, &private, &proof, &[]);
    absent(&store, &id);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &bookmark(&id, "", false, 10_000))],
    );
    assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND server_version=1 FROM entity_cursors WHERE kind=3 AND identity=?",[id.as_bytes()],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_owner_purge_withdrawal_history_and_space_cascade_are_atomic() {
    for point in 0..7 {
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
                arrival(1, &orphan_tests::ordinary_space()),
                arrival(1, &orphan_tests::owned("removed", "", "dying-space", false)),
            ],
        );
        rename(&mut store, "removed", 235);
        let h = drain(&mut store, &private, &proof, &[]);
        let (p, j) = claim_tests::initial_preparation(&mut store, &h, &private);
        drop(p);
        let h = hidden(&mut store, &private, &proof);
        let trigger = match point {
            0 => Some(
                "CREATE TRIGGER fail_owner_history BEFORE INSERT ON lifecycle_journals WHEN NEW.kind=23 BEGIN SELECT RAISE(ABORT,'synthetic owner history failure'); END",
            ),
            1 => Some(
                "CREATE TRIGGER fail_owner_history AFTER INSERT ON lifecycle_journals WHEN NEW.kind=23 BEGIN SELECT RAISE(ABORT,'synthetic owner history failure'); END",
            ),
            2 => Some(
                "CREATE TRIGGER fail_owner_history BEFORE DELETE ON entity_cursors WHEN OLD.kind=3 BEGIN SELECT RAISE(ABORT,'synthetic cursor removal failure'); END",
            ),
            3 => Some(
                "CREATE TRIGGER fail_owner_history BEFORE UPDATE OF status ON prepared_batches WHEN NEW.status=7 BEGIN SELECT RAISE(ABORT,'synthetic withdrawal failure'); END",
            ),
            _ => None,
        };
        let before = f.scan();
        if let Some(sql) = trigger {
            store.db.execute_batch(sql).unwrap();
        }
        store.failure = match point {
            4 => Some(Failure::Row),
            5 => Some(Failure::Sequence),
            6 => Some(Failure::Commit),
            _ => None,
        };
        let result = store.sweep_sync_space_retention(store.token(), &h, 1001 + RETENTION_MS);
        if trigger.is_some() {
            store
                .db
                .execute_batch("DROP TRIGGER fail_owner_history")
                .unwrap();
        }
        assert!(result.is_err(), "point {point}");
        if point == 6 {
            assert_eq!(result, Err(Error::CommitOutcomeUnknown));
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        if point == 6 {
            absent(&store, "removed");
            assert_eq!(
                journal::read(&store.db, j.artifact.record().context.batch)
                    .unwrap()
                    .unwrap()
                    .status,
                journal::Status::WithdrawnUnsent
            );
        } else {
            assert_eq!(f.scan(), before, "point {point}");
        }
    }
}

#[test]
fn bookmark_owner_purge_damaged_or_missing_history_refuses_mount_without_rewrite() {
    for sql in [
        "DELETE FROM lifecycle_journals WHERE kind=23",
        "UPDATE lifecycle_journals SET expected_revision=0 WHERE kind=23",
        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=23",
        "UPDATE lifecycle_journals SET target_identity=CAST('other' AS BLOB) WHERE kind=23",
        "UPDATE lifecycle_journals SET evidence=CAST(evidence||x'00' AS BLOB) WHERE kind=23",
    ] {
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
                arrival(1, &orphan_tests::ordinary_space()),
                arrival(1, &orphan_tests::owned("removed", "", "dying-space", false)),
            ],
        );
        let h = hidden(&mut store, &private, &proof);
        purge(&mut store, &h);
        drop(store);
        f.connection().execute(sql, []).unwrap();
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(f.scan(), before, "{sql}");
    }
}

#[test]
fn bookmark_owner_purge_and_time_expiry_choose_the_latest_incarnation_owner() {
    for expiry_last in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let first = if expiry_last {
            orphan_tests::owned("removed", "", "dying-space", true)
        } else {
            bookmark("removed", "", true, 100)
        };
        drain(
            &mut store,
            &private,
            &proof,
            &[
                arrival(1, &orphan_tests::ordinary_space()),
                arrival(1, &first),
            ],
        );
        if expiry_last {
            let h = hidden(&mut store, &private, &proof);
            purge(&mut store, &h);
        } else {
            let h = drain(
                &mut store,
                &private,
                &proof,
                &[revival_tests::death("removed", 2)],
            );
            assert_eq!(
                store
                    .sweep_sync_bookmark_cursor_retention(store.token(), &h, 1001 + RETENTION_MS)
                    .unwrap()
                    .expired,
                1
            );
        }
        let newer = if expiry_last {
            bookmark("removed", "", true, 3000)
        } else {
            orphan_tests::owned("removed", "", "dying-space", true)
        };
        drain(&mut store, &private, &proof, &[arrival(3, &newer)]);
        if expiry_last {
            let h = drain(
                &mut store,
                &private,
                &proof,
                &[revival_tests::death("removed", 4)],
            );
            assert_eq!(
                store
                    .sweep_sync_bookmark_cursor_retention(store.token(), &h, 1001 + RETENTION_MS)
                    .unwrap()
                    .expired,
                1
            );
        } else {
            let h = hidden(&mut store, &private, &proof);
            purge(&mut store, &h);
        }
        absent(&store, "removed");
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &bookmark("late-child", "removed", false, 5000))],
        );
        let (claim,owner,deleted):(Option<String>,Option<Vec<u8>>,Option<i64>)=store.db.query_row("SELECT local_claim,owner_uuid,deleted_at_ms FROM entity_cursors WHERE kind=3 AND identity=CAST('late-child' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!(claim.is_some(), expiry_last);
        assert_eq!(deleted.is_some(), !expiry_last);
        assert_eq!(
            owner.as_deref(),
            Some(if expiry_last {
                b"default-space".as_slice()
            } else {
                b"dying-space".as_slice()
            })
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn bookmark_owner_purge_keeps_partial_rejection_through_parking_then_retires_epoch_authority() {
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
            arrival(1, &orphan_tests::ordinary_space()),
            arrival(1, &orphan_tests::owned("removed", "", "dying-space", false)),
        ],
    );
    remove(&mut store, "removed");
    let stamp:i64=store.db.query_row("SELECT delete_decided_at FROM entity_cursors WHERE kind=3 AND identity=CAST('removed' AS BLOB)",[],|r|r.get(0)).unwrap();
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, j) = issue(&mut store, &h, &private, 150);
    complete(&mut store, a, &j, 1, 4).unwrap();
    let h = hidden(&mut store, &private, &proof);
    purge(&mut store, &h);
    absent(&store, "removed");
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(
            2,
            &bookmark("removed", "waiting-parent", false, stamp + 1000),
        )],
    );
    assert!(store.db.query_row("SELECT pending_delete=1 AND delete_rejections=1 AND pending_inbound IS NOT NULL AND local_claim IS NULL FROM entity_cursors WHERE kind=3 AND identity=CAST('removed' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(
            1,
            &bookmark("waiting-parent", "", true, stamp + 2000),
        )],
    );
    assert!(store.db.query_row("SELECT pending_delete=0 AND delete_rejections=0 AND local_claim IS NOT NULL FROM entity_cursors WHERE kind=3 AND identity=CAST('removed' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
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
                "SELECT count(*) FROM lifecycle_journals WHERE kind=23",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert_eq!(store.db.query_row("SELECT count(*) FROM lifecycle_journals j JOIN sync_state s ON s.enrollment_epoch=j.enrollment_epoch WHERE j.kind=23",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_owner_purge_keeps_an_oversized_first_request_and_cursor_without_acceptance() {
    use phi_core::bookmarks::movement::{Owner, Parent};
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
            arrival(1, &orphan_tests::ordinary_space()),
            arrival(1, &orphan_tests::owned("anchor", "", "dying-space", true)),
        ],
    );
    let (profile,space):(String,String)=store.db.query_row("SELECT s.profile_id,s.local_id FROM spaces s JOIN space_mappings m ON m.local_ref_kind=1 AND m.local_ref_id=s.local_id WHERE m.global_uuid=CAST('dying-space' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
    let mut r = super::super::super::super::bookmark_creation::command();
    r.expected_revision = None;
    r.operation = OperationId::from_bytes([234; 16]);
    let Command::CreateBookmark(b) = &mut r.command else {
        panic!()
    };
    b.destination.owner = Owner {
        profile: LocalProfileId::new(profile).unwrap(),
        space: SpaceRef::Space(LocalSpaceId::new(space).unwrap()),
    };
    b.destination.parent = Parent::UseRoot;
    store.execute_at(store.token(), &r, date()).unwrap();
    let h = drain(&mut store, &private, &proof, &[]);
    let (p, j) = claim_tests::initial_preparation(&mut store, &h, &private);
    let sent = &j.artifact.record().entries[0].snapshot;
    assert_eq!(sent.base_server_id, None);
    let id = String::from_utf8(sent.key.identity.clone()).unwrap();
    let attempt = store.issue_sync_commit(store.token(), p, &private).unwrap();
    assert_eq!(
        store
            .finish_sync_commit(
                attempt,
                HttpResponse {
                    headers: &[],
                    received: ReceivedAt {
                        wall_ms: 1000,
                        monotonic_ms: store.sync_session.observed_time()
                    },
                    status: 413,
                    body: b"request too large"
                }
            )
            .unwrap(),
        publish::Progress::Blocked(publish::Block::Oversized)
    );
    let h = hidden(&mut store, &private, &proof);
    assert_eq!(purge(&mut store, &h).purged, 1);
    assert!(store.db.query_row("SELECT server_id IS NULL AND server_version=0 AND local_claim IS NULL FROM entity_cursors WHERE kind=3 AND identity=?",[id.as_bytes()],|r|r.get::<_,bool>(0)).unwrap());
    assert_eq!(
        journal::read(&store.db, j.artifact.record().context.batch)
            .unwrap()
            .unwrap()
            .status,
        journal::Status::Oversized
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=23 AND target_identity=?",
                [id.as_bytes()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
