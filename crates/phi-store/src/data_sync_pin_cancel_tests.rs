//! A9 through actual pages: a decision clears only with committed reconstruction.
use super::*;

fn remove(store: &mut Store<'_, '_>, id: &str, operation: u8) -> i64 {
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([operation; 16]),
        expected_revision: None,
        command: Command::DeletePin(phi_core::pins::Delete {
            only_this_pane: false,
            id: LocalTabId::new(local(&store.db, id)).unwrap(),
            owner: phi_core::pins::Owner::App,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(_)
    ));
    store
        .db
        .query_row(
            "SELECT delete_decided_at FROM entity_cursors WHERE kind=4 AND identity=?",
            [key(id)],
            |r| r.get(0),
        )
        .unwrap()
}

fn later(id: &str, stamp: i64, mode: u8) -> Vec<u8> {
    let mut e = PhiEntity::decode(&pin(id, "", "V", 100)).unwrap();
    let Some(EntityKind::PinTab(p)) = &mut e.kind else {
        panic!()
    };
    match mode {
        0 => p.title = Some(SettingValue::string("Remote newer title", stamp)),
        1 => p.title = Some(SettingValue::string(id, stamp)),
        2 => p.rank = Some(SettingValue::string("V", stamp)),
        _ => p.rank = Some(SettingValue::string("W", stamp)),
    }
    e.encode()
}

#[test]
fn repeated_pin_deletions_at_a_saturated_clock_keep_distinct_original_incarnations() {
    use crate::data::pins::local_deletion as decisions;
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &pin("same-stamp", "", "V", 100))],
    );
    store.control.observe(i64::MAX).unwrap();
    assert_eq!(remove(&mut store, "same-stamp", 231), i64::MAX);
    let identity = phi_core::pin_identity::Key::decode(&key("same-stamp")).unwrap();
    let first = decisions::latest(&store.db, &identity).unwrap().unwrap();
    drain(
        &mut store,
        &private,
        &proof,
        &[deletion_tests::death("same-stamp", 2)],
    );
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(3, &pin("same-stamp", "", "V", i64::MAX))],
    );
    assert_eq!(remove(&mut store, "same-stamp", 232), i64::MAX);
    let second = decisions::latest(&store.db, &identity).unwrap().unwrap();
    assert_eq!(first.stamp, second.stamp);
    assert_eq!(first.date, second.date);
    assert!(first.revision < second.revision);
    assert_eq!(
        decisions::at(&store.db, &identity, first.revision).unwrap(),
        Some(first)
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        decisions::latest(&store.db, &identity).unwrap(),
        Some(second)
    );
}

#[test]
fn a_newer_pin_edit_cancels_local_deletion_only_when_the_missing_row_is_reconstructed() {
    for mode in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &pin("cancelled-pin", "", "V", 100))],
        );
        let decision = remove(&mut store, "cancelled-pin", 231);
        let raw = later("cancelled-pin", decision + 1, mode);
        drain(&mut store, &private, &proof, &[arrival(2, &raw)]);
        assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND pending_delete=0 AND delete_decided_at IS NULL AND deleted_at_ms IS NULL AND server_payload=? AND reconciled_payload=? AND server_version=2 FROM entity_cursors WHERE kind=4 AND identity=?",params![raw,raw,key("cancelled-pin")],|r|r.get::<_,bool>(0)).unwrap(),"{mode}");
        let restored = local(&store.db, "cancelled-pin");
        assert!(store.db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=? AND row_kind=3 AND content_intent IS NULL)",[&restored],|r|r.get::<_,bool>(0)).unwrap());
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        drain(&mut store, &private, &proof, &[arrival(2, &raw)]);
        assert_eq!(local(&store.db, "cancelled-pin"), restored);
    }
}

#[test]
fn older_or_equal_pin_edits_advance_the_actual_cas_base_without_cancelling_local_deletion() {
    for delta in [-1, 0] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &pin("kept-delete", "", "V", 100))],
        );
        let decision = remove(&mut store, "kept-delete", 231);
        let raw = later("kept-delete", decision + delta, 0);
        drain(&mut store, &private, &proof, &[arrival(2, &raw)]);
        assert!(store.db.query_row("SELECT local_claim IS NULL AND pending_delete=1 AND delete_decided_at=? AND server_payload=? AND server_version=2 FROM entity_cursors WHERE kind=4 AND identity=?",params![decision,raw,key("kept-delete")],|r|r.get::<_,bool>(0)).unwrap());
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(3, &later("kept-delete", decision + 1, 0))],
        );
        assert!(store.db.query_row("SELECT pending_delete=0 AND local_claim IS NOT NULL AND server_version=3 FROM entity_cursors WHERE kind=4 AND identity=?",[key("kept-delete")],|r|r.get::<_,bool>(0)).unwrap());
    }
}

#[test]
fn cancelling_pin_deletion_withdraws_unsent_work_but_waits_for_the_exact_unknown_request() {
    for unknown in [false, true] {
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
            &[arrival(1, &pin("request-cancel", "", "V", 100))],
        );
        claim_tests::settle_empty(&mut store, &h, &private);
        edit(&mut store, "request-cancel", 230);
        let h = drain(&mut store, &private, &proof, &[]);
        let Preparation::Ready(prepared) = store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([210; 16]),
                &private,
            )
            .unwrap()
        else {
            panic!()
        };
        let original = journal::read(&store.db, BatchId::from_bytes([210; 16]))
            .unwrap()
            .unwrap();
        if unknown {
            let attempt = store
                .issue_sync_commit(store.token(), prepared, &private)
                .unwrap();
            store.fail_sync_commit(attempt).unwrap();
        }
        let decision = remove(&mut store, "request-cancel", 231);
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[arrival(3, &later("request-cancel", decision + 1, 0))],
        );
        if unknown {
            assert!(store.db.query_row("SELECT local_claim IS NULL AND pending_delete=1 FROM entity_cursors WHERE kind=4 AND identity=?",[key("request-cancel")],|r|r.get::<_,bool>(0)).unwrap());
            let (a, j) = issue(&mut store, &h, &private, 220);
            assert_eq!(a.body(), original.artifact.record().exact_request);
            complete(&mut store, a, &j, 2, 1).unwrap();
            assert!(store.db.query_row("SELECT pending_delete=1 AND local_claim IS NULL FROM entity_cursors WHERE kind=4 AND identity=?",[key("request-cancel")],|r|r.get::<_,bool>(0)).unwrap());
            drain(&mut store, &private, &proof, &[]);
        }
        assert_eq!(
            journal::read(&store.db, BatchId::from_bytes([210; 16]))
                .unwrap()
                .unwrap()
                .status,
            if unknown {
                journal::Status::Processed
            } else {
                journal::Status::WithdrawnUnsent
            }
        );
        assert!(store.db.query_row("SELECT pending_delete=0 AND local_claim IS NOT NULL AND server_version=3 FROM entity_cursors WHERE kind=4 AND identity=?",[key("request-cancel")],|r|r.get::<_,bool>(0)).unwrap());
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn cancelled_pin_deletion_and_row_reconstruction_commit_at_the_same_failure_boundary() {
    let mut boundaries = 0;
    for failure in [
        Failure::SyncPage(0),
        Failure::SyncPage(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ]
    .into_iter()
    .chain((0..32).map(Failure::SyncPin))
    {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &pin("atomic-cancel", "", "V", 100))],
        );
        let decision = remove(&mut store, "atomic-cancel", 231);
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        store.failure = Some(failure);
        let result = finish(
            &mut store,
            &h,
            &private,
            &page(
                b"atomic-cancel",
                false,
                &[arrival(2, &later("atomic-cancel", decision + 1, 1))],
            ),
        );
        let exhausted = matches!(failure, Failure::SyncPin(_)) && result.is_ok();
        if !exhausted {
            assert!(result.is_err(), "{failure:?}");
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let restored=store.db.query_row("SELECT pending_delete=0 AND local_claim IS NOT NULL FROM entity_cursors WHERE kind=4 AND identity=?",[key("atomic-cancel")],|r|r.get::<_,bool>(0)).unwrap();
        assert_eq!(
            restored,
            failure == Failure::Commit || exhausted,
            "{failure:?}"
        );
        if !restored {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        if exhausted {
            break;
        }
        boundaries += 1;
    }
    assert!(boundaries >= 9);
}

#[test]
fn split_refusal_keeps_a_pin_delete_pending_until_reconstruction_can_preserve_both_intents() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    drain(
        &mut store,
        &private,
        &proof,
        &[
            arrival(1, &pin("split-cancel-a", "", "V", 100)),
            arrival(1, &pin("split-cancel-b", "split-cancel-c", "W", 100)),
            arrival(1, &pin("split-cancel-c", "split-cancel-b", "X", 100)),
        ],
    );
    let b = local(&store.db, "split-cancel-b");
    let c = local(&store.db, "split-cancel-c");
    let decision = remove(&mut store, "split-cancel-a", 231);
    let mut next = PhiEntity::decode(&pin("split-cancel-a", "split-cancel-b", "V", 100)).unwrap();
    let Some(EntityKind::PinTab(p)) = &mut next.kind else {
        panic!()
    };
    p.title = Some(SettingValue::string("New remote content", decision + 1));
    drain(&mut store, &private, &proof, &[arrival(2, &next.encode())]);
    assert!(store.db.query_row("SELECT pending_delete=1 AND local_claim IS NULL FROM entity_cursors WHERE kind=4 AND identity=?",[key("split-cancel-a")],|r|r.get::<_,bool>(0)).unwrap());
    assert!(
        store
            .db
            .query_row(
                "SELECT split_partner=? FROM tab_rows WHERE local_id=?",
                params![c, b],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let Some(EntityKind::PinTab(p)) = &mut next.kind else {
        panic!()
    };
    p.split_partner_uuid = Some(SettingValue::string("", decision + 2));
    drain(&mut store, &private, &proof, &[arrival(3, &next.encode())]);
    assert!(store.db.query_row("SELECT pending_delete=0 AND local_claim IS NOT NULL FROM entity_cursors WHERE kind=4 AND identity=?",[key("split-cancel-a")],|r|r.get::<_,bool>(0)).unwrap());
    assert!(
        store
            .db
            .query_row(
                "SELECT split_partner=? FROM tab_rows WHERE local_id=?",
                params![c, b],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn a_pin_unpinned_after_yield_or_rejected_revival_can_accept_a_newer_actual_edit() {
    for code in [0, 2, 4] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &pin("revival-cancel", "", "V", 100))],
        );
        edit(&mut store, "revival-cancel", 230);
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[deletion_tests::death("revival-cancel", 2)],
        );
        if code != 0 {
            let (a, j) = issue(&mut store, &h, &private, 210);
            complete(&mut store, a, &j, 3, code).unwrap();
        }
        let decision = remove(&mut store, "revival-cancel", 231);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let raw = later("revival-cancel", decision + 1, 0);
        drain(&mut store, &private, &proof, &[arrival(4, &raw)]);
        assert!(store.db.query_row("SELECT pending_delete=0 AND delete_decided_at IS NULL AND local_claim IS NOT NULL AND deleted_at_ms IS NULL AND server_version=4 AND server_payload=? AND reconciled_payload=? FROM entity_cursors WHERE kind=4 AND identity=?",params![raw,raw,key("revival-cancel")],|r|r.get::<_,bool>(0)).unwrap(),"{code}");
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
