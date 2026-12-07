//! Queued deletion remains owned by publication after physical scope conversion.
use super::*;

fn queued(
    store: &mut Store<'_, '_>,
    rejects: u8,
    conflict: bool,
    live_ack: bool,
) -> (DevicePrivateKey, DeviceAuthorization) {
    let (private, proof) = paired(store);
    app_scope(store);
    let h = drain(
        store,
        &private,
        &proof,
        &[
            arrival(1, &pin("terminal-scope", "", "V", 100)),
            arrival(1, &pin("survivor", "", "W", 110)),
        ],
    );
    claim_tests::settle_empty(store, &h, &private);
    if live_ack {
        edit(store, "terminal-scope", 230);
        let h = empty_round(store, &private, &proof);
        let (attempt, j) = issue(store, &h, &private, 205);
        complete(store, attempt, &j, 2, 1).unwrap();
    }
    let remove = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([231; 16]),
        expected_revision: None,
        command: Command::DeletePin(phi_core::pins::Delete {
            only_this_pane: false,
            id: LocalTabId::new(local(&store.db, "terminal-scope")).unwrap(),
            owner: phi_core::pins::Owner::App,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &remove, date()).unwrap(),
        Outcome::Changed(_)
    ));
    for n in 0..rejects {
        let h = empty_round(store, &private, &proof);
        let (attempt, j) = issue(store, &h, &private, 150 + n * 5);
        complete(store, attempt, &j, 1, 4).unwrap();
    }
    if conflict {
        let h = empty_round(store, &private, &proof);
        let (attempt, j) = issue(store, &h, &private, 170);
        assert_eq!(
            complete(store, attempt, &j, 7, 2).unwrap(),
            publish::Progress::PullRequired
        );
        finish(
            store,
            &h,
            &private,
            &page(b"queued-delete-conflict", false, &[]),
        )
        .unwrap();
    }
    (private, proof)
}
pub(super) fn pending(
    store: &mut Store<'_, '_>,
    rejects: u8,
    conflict: bool,
) -> (Request, DevicePrivateKey, DeviceAuthorization) {
    let (private, proof) = queued(store, rejects, conflict, false);
    (
        terminal_scope_request(store, Scope::Profile),
        private,
        proof,
    )
}
pub(super) fn pending_empty(
    store: &mut Store<'_, '_>,
) -> (Request, DevicePrivateKey, DeviceAuthorization) {
    let (private, proof) = queued(store, 1, true, false);
    let remove = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([232; 16]),
        expected_revision: None,
        command: Command::DeletePin(phi_core::pins::Delete {
            only_this_pane: false,
            id: LocalTabId::new(local(&store.db, "survivor")).unwrap(),
            owner: phi_core::pins::Owner::App,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &remove, date()).unwrap(),
        Outcome::Changed(_)
    ));
    (
        terminal_scope_request(store, Scope::Profile),
        private,
        proof,
    )
}

#[test]
fn pending_delete_scope_preserves_the_queue_and_resumes_original_publication() {
    for (rejects, conflict) in [(0, false), (1, false), (2, false), (1, true)] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (apply, private, _) = pending(&mut store, rejects, conflict);
        let before = terminal_row(&store.db);
        let original = crate::data::pins::local_deletion::latest(
            &store.db,
            &Key::decode(&key("terminal-scope")).unwrap(),
        )
        .unwrap()
        .unwrap();
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(
            matches!(result, Outcome::Changed(_)),
            "{rejects}/{conflict}: {result:?}"
        );
        assert_eq!(terminal_row(&store.db), before);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        settle_scope_setting(&mut store, &private, &proof, 250);
        let h = empty_round(&mut store, &private, &proof);
        let (attempt, j) = issue(&mut store, &h, &private, 210);
        let sent = &j.artifact.record().entries[0].snapshot;
        assert!(sent.deleted);
        assert_eq!(sent.key.identity, key("terminal-scope"));
        assert_eq!(sent.local_revision, original.revision);
        assert_eq!(sent.base_server_version, if conflict { 7 } else { 1 });
        assert_eq!(sent.scope_generation, Some(1));
        complete(&mut store, attempt, &j, if conflict { 8 } else { 2 }, 1).unwrap();
        assert!(store.db.query_row("SELECT pending_delete=0 AND local_claim IS NULL AND deleted_at_ms=1000 AND delete_rejections=0 FROM entity_cursors WHERE kind=4 AND identity=?", [key("terminal-scope")], |r| r.get::<_,bool>(0)).unwrap());
        retire_metadata(&mut store);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn pending_delete_scope_preserves_supersession_by_the_original_live_ack() {
    for terminal in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = queued(&mut store, 0, false, true);
        if terminal {
            let h = empty_round(&mut store, &private, &proof);
            let (attempt, j) = issue(&mut store, &h, &private, 210);
            complete(&mut store, attempt, &j, 3, 1).unwrap();
        }
        assert_eq!(store.db.query_row("SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=4 AND resolved_by_version=2", [], |r|r.get::<_,i64>(0)).unwrap(), 1);
        let before = terminal_row(&store.db);
        let apply = terminal_scope_request(&mut store, Scope::Profile);
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(
            matches!(result, Outcome::Changed(_)),
            "terminal={terminal}: {result:?}"
        );
        assert_eq!(terminal_row(&store.db), before);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn pending_delete_scope_rechecks_the_queue_at_every_write_boundary() {
    for failure in [
        Failure::PinScope(0),
        Failure::PinScope(1),
        Failure::PinScope(2),
        Failure::PinScope(5),
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::PinScopeJournal,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let request = pending(&mut store, 1, true).0;
        let queue = terminal_row(&store.db);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store.execute_at(store.token(), &request, date()).is_err(),
            "{failure:?}"
        );
        drop(store);
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let result = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(
            matches!(result, Outcome::Changed(_)),
            "{failure:?}: {result:?}"
        );
        assert_eq!(terminal_row(&store.db), queue);
        let after = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), after);
    }
}

#[test]
fn pending_delete_scope_recovers_actual_process_exits() {
    for phase in ["uncommitted", "committed"] {
        let f = Fixture::new();
        let (apply, queue) = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let apply = pending(&mut store, 1, true).0;
            (apply, terminal_row(&store.db))
        };
        let before = f.scan();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "data::tests::sync_tests::pin_tests::publication_tests::repair_page_tests::application_tests::scope_tests::history_tests::closed_repair_scope_crash_child", "--nocapture"])
            .env("PHI_SCOPE_HISTORY_CRASH_DATA", &f.path)
            .env("PHI_SCOPE_HISTORY_CRASH_PHASE", phase).output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(if phase == "committed" { 72 } else { 71 }),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if phase == "uncommitted" {
            assert_eq!(f.scan(), before);
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .receipt(store.token(), apply.operation)
                .unwrap()
                .is_some(),
            phase == "committed"
        );
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(result, Outcome::Changed(_)));
        assert_eq!(terminal_row(&store.db), queue);
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn pending_delete_scope_leaves_unknown_requests_with_the_exact_request_owner() {
    use crate::data::pin_scope::follower::{Progress, Trigger};
    for dispatched in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = queued(&mut store, 0, false, false);
        let h = empty_round(&mut store, &private, &proof);
        let Preparation::Ready(prepared) = store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([210; 16]),
                &private,
            )
            .unwrap()
        else {
            panic!("queued deletion");
        };
        if dispatched {
            store
                .issue_sync_commit(store.token(), prepared, &private)
                .unwrap();
        }
        let batch = BatchId::from_bytes([210; 16]);
        let original = journal::read(&store.db, batch).unwrap().unwrap();
        assert!(
            original
                .artifact
                .record()
                .entries
                .iter()
                .all(|e| e.snapshot.deleted)
        );
        let apply = terminal_scope_request(&mut store, Scope::Profile);
        let before = f.scan();
        assert!(matches!(
            store
                .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
                .unwrap(),
            Progress::Waiting(_)
        ));
        assert_eq!(f.scan(), before);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = empty_round(&mut store, &private, &proof);
        if dispatched {
            let (attempt, replay) = issue(&mut store, &h, &private, 215);
            assert_eq!(replay.artifact.record(), original.artifact.record());
            assert_eq!(attempt.body(), original.artifact.record().exact_request);
            complete(&mut store, attempt, &replay, 2, 1).unwrap();
        } else {
            assert!(matches!(
                store
                    .prepare_sync_next(
                        store.token(),
                        &h,
                        OperationId::from_bytes([215; 16]),
                        &private
                    )
                    .unwrap(),
                Preparation::Blocked(publish::Block::PinScope)
            ));
            let withdrawn = journal::read(&store.db, batch).unwrap().unwrap();
            assert_eq!(withdrawn.status, journal::Status::WithdrawnUnsent);
            assert_eq!(withdrawn.artifact.record(), original.artifact.record());
        }
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(
            matches!(result, Outcome::Changed(_)),
            "dispatched={dispatched}: {result:?}"
        );
        if !dispatched {
            settle_scope_setting(&mut store, &private, &proof, 250);
            let h = empty_round(&mut store, &private, &proof);
            let (attempt, retry) = issue(&mut store, &h, &private, 220);
            assert_ne!(retry.artifact.record().context.batch, batch);
            assert_eq!(
                retry.artifact.record().entries[0].snapshot.local_revision,
                original.artifact.record().entries[0]
                    .snapshot
                    .local_revision
            );
            complete(&mut store, attempt, &retry, 2, 1).unwrap();
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn pending_delete_scope_refuses_a_missing_original_decision_or_rejection() {
    for rejected in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let apply = pending(&mut store, u8::from(rejected), false).0;
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        if rejected {
            assert_eq!(
                store
                    .db
                    .execute(
                        "UPDATE prepared_batches SET response=NULL WHERE batch_uuid=?",
                        [BatchId::from_bytes([150; 16]).as_bytes().as_slice()]
                    )
                    .unwrap(),
                1
            );
        } else {
            assert_eq!(
                store
                    .db
                    .execute(
                        "DELETE FROM lifecycle_journals WHERE kind=24 AND target_identity=?",
                        [key("terminal-scope")]
                    )
                    .unwrap(),
                1
            );
        }
        let before = f.scan();
        assert!(store.execute_at(store.token(), &apply, date()).is_err());
        assert_eq!(f.scan(), before);
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err());
    }
}

#[test]
fn pending_delete_scope_retains_association_loss_until_its_policy_owner_finalizes() {
    for (ack_before_loss, finalize_before_scope) in
        [(false, false), (true, false), (false, true), (true, true)]
    {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &pin("terminal-scope", "", "V", 100))],
        );
        claim_tests::settle_empty(&mut store, &h, &private);
        if ack_before_loss {
            edit(&mut store, "terminal-scope", 233);
            let h = empty_round(&mut store, &private, &proof);
            let (attempt, j) = issue(&mut store, &h, &private, 205);
            complete(&mut store, attempt, &j, 2, 1).unwrap();
        }
        edit(&mut store, "terminal-scope", 230);
        let h = empty_round(&mut store, &private, &proof);
        let (attempt, j) = issue(&mut store, &h, &private, 210);
        complete(&mut store, attempt, &j, 1, 4).unwrap();
        let remove = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([231; 16]),
            expected_revision: None,
            command: Command::DeletePin(phi_core::pins::Delete {
                only_this_pane: false,
                id: LocalTabId::new(local(&store.db, "terminal-scope")).unwrap(),
                owner: phi_core::pins::Owner::App,
                scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            }),
        };
        assert!(matches!(
            store.execute_at(store.token(), &remove, date()).unwrap(),
            Outcome::Changed(_)
        ));
        assert!(store.db.query_row("SELECT pending_delete=1 AND server_id IS NULL AND server_version=0 AND local_claim IS NULL FROM entity_cursors WHERE kind=4 AND identity=?", [key("terminal-scope")], |r| r.get::<_,bool>(0)).unwrap());
        if finalize_before_scope {
            let h = empty_round(&mut store, &private, &proof);
            claim_tests::settle_empty(&mut store, &h, &private);
        }
        let before = terminal_row(&store.db);
        let apply = terminal_scope_request(&mut store, Scope::Profile);
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
        assert_eq!(terminal_row(&store.db), before);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        settle_scope_setting(&mut store, &private, &proof, 250);
        let h = empty_round(&mut store, &private, &proof);
        claim_tests::settle_empty(&mut store, &h, &private);
        assert!(store.db.query_row("SELECT pending_delete=0 AND deleted_at_ms IS NOT NULL AND server_id IS NULL AND server_version=0 FROM entity_cursors WHERE kind=4 AND identity=?", [key("terminal-scope")], |r| r.get::<_,bool>(0)).unwrap());
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM lifecycle_journals WHERE kind=26 AND target_identity=?",
                    [key("terminal-scope")],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
        retire_metadata(&mut store);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn pending_delete_scope_history_refuses_rehashed_substituted_decisions() {
    for fault in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let apply = pending(&mut store, 1, true).0;
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        let mut raw: Vec<u8> = store
            .db
            .query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=31 AND target_identity=?",
                [apply.operation.as_bytes().as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        let outer = b"phi-pin-scope-conversion-v18\0";
        assert!(raw.starts_with(outer));
        let mut at = outer.len();
        let inner = count_at(&raw, &mut at);
        at += inner;
        assert_eq!(count_at(&raw, &mut at), 1);
        let length = count_at(&raw, &mut at);
        let prefix = b"phi-pin-retained-pending-deletion-v1\0";
        assert!(raw[at..].starts_with(prefix));
        assert_eq!(at + length, raw.len());
        at += prefix.len() + 16;
        let birthday = count_at(&raw, &mut at);
        at += birthday;
        let epoch = at;
        let revision = at + 16;
        let stamp = at + 24;
        at += 32;
        let local = count_at(&raw, &mut at);
        assert!(local > 0);
        match fault {
            0 => raw[epoch..epoch + 8].copy_from_slice(&i64::MAX.to_be_bytes()),
            1 => raw[revision..revision + 8].copy_from_slice(&1i64.to_be_bytes()),
            2 => raw[stamp..stamp + 8].copy_from_slice(&0i64.to_be_bytes()),
            3 => raw[at] ^= 1,
            _ => unreachable!(),
        }
        store.db.execute("UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=31 AND target_identity=?", params![raw, Sha256::digest(&raw).as_slice(), apply.operation.as_bytes().as_slice()]).unwrap();
        let before = f.scan();
        assert!(
            store.execute_at(store.token(), &apply, date()).is_err(),
            "fault={fault}"
        );
        assert_eq!(f.scan(), before);
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "fault={fault}");
    }
}

#[test]
fn pending_delete_scope_preserves_inactive_source_claims_during_target_landing() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (apply, private, proof) = pending(&mut store, 1, true);
    let result = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)));
    settle_scope_setting(&mut store, &private, &proof, 250);
    let backup = local(&store.db, "survivor");
    let original_cursor = crate::data::pins::retained::capture_row(
        &store.db,
        &Key::decode(&key("survivor")).unwrap(),
    )
    .unwrap();
    let saved_row = |db: &Connection| {
        let mut q = db
            .prepare("SELECT * FROM tab_rows WHERE local_id=?")
            .unwrap();
        let columns = q.column_count();
        q.query_row([&backup], |r| {
            (0..columns)
                .map(|i| r.get::<_, rusqlite::types::Value>(i))
                .collect::<Result<Vec<_>, _>>()
        })
        .unwrap()
    };
    let original_row = saved_row(&store.db);
    let queue = terminal_row(&store.db);
    let owner = crate::data::pins::wire_owner(
        &store.db,
        &phi_core::pins::Owner::Profile(LocalProfileId::new("Default".into()).unwrap()),
    )
    .unwrap()
    .unwrap();
    let raw = owned("terminal-scope", owner);
    let incoming = phi_core::sync::prepared::EntityKey::from_payload(&raw).unwrap();
    land(
        &mut store,
        &private,
        &proof,
        b"before-unsigned-target-ack",
        &[arrival(1, &raw)],
    );
    assert!(store.db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=? AND local_claim IS NOT NULL)", [&incoming.identity], |r| r.get::<_,bool>(0)).unwrap());
    assert_eq!(terminal_row(&store.db), queue);
    assert_eq!(saved_row(&store.db), original_row);
    assert_eq!(
        crate::data::pins::retained::capture_row(
            &store.db,
            &Key::decode(&key("survivor")).unwrap()
        )
        .unwrap(),
        original_cursor
    );
    let h = empty_round(&mut store, &private, &proof);
    let (attempt, deletion) = issue(&mut store, &h, &private, 210);
    assert!(deletion.artifact.record().entries[0].snapshot.deleted);
    complete(&mut store, attempt, &deletion, 8, 1).unwrap();
    let h = empty_round(&mut store, &private, &proof);
    let (attempt, live) = issue(&mut store, &h, &private, 220);
    assert!(
        live.artifact
            .record()
            .entries
            .iter()
            .all(|e| !e.snapshot.deleted && e.snapshot.key.identity != incoming.identity)
    );
    complete(&mut store, attempt, &live, 1, 1).unwrap();
    land(
        &mut store,
        &private,
        &proof,
        b"after-unsigned-target-ack",
        &[arrival(1, &raw)],
    );
    assert!(store.db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=? AND local_claim IS NOT NULL)", [&incoming.identity], |r| r.get::<_,bool>(0)).unwrap());
    assert_eq!(saved_row(&store.db), original_row);
    assert_eq!(
        crate::data::pins::retained::capture_row(
            &store.db,
            &Key::decode(&key("survivor")).unwrap()
        )
        .unwrap(),
        original_cursor
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        result
    );
    assert_eq!(f.scan(), before);
}
