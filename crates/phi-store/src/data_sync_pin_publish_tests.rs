//! Real account dispatcher and exact Pin request settlement. Synthetic stores only.
use super::*;
use crate::data::sync::{
    journal,
    publish::{self, Preparation},
};
use phi_core::{ids::BatchId, projection::Kind};
#[path = "data_sync_pin_cancel_tests.rs"]
mod cancel_tests;
#[path = "data_sync_pin_claim_tests.rs"]
mod claim_tests;
#[path = "data_sync_pin_cursor_expiry_tests.rs"]
mod cursor_expiry_tests;
#[path = "data_sync_pin_deletion_tests.rs"]
mod deletion_tests;
#[path = "data_sync_pin_kept_death_tests.rs"]
mod kept_death_tests;
#[path = "data_sync_pin_local_publish_tests.rs"]
mod local_delete_tests;
#[path = "data_sync_pin_owner_purge_tests.rs"]
mod owner_purge_tests;
#[path = "data_sync_pin_repair_page_tests.rs"]
mod repair_page_tests;
#[path = "data_sync_pin_retired_scope_tests.rs"]
pub(in crate::data::tests) mod retired_scope_tests;
#[path = "data_sync_pin_revocation_tests.rs"]
mod revocation_tests;
#[path = "data_sync_pin_scope_tests.rs"]
pub(in crate::data::tests) mod scope_tests;
#[path = "data_sync_pin_settlement_tests.rs"]
mod settlement_tests;

fn drain(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    pins: &[Vec<u8>],
) -> sync::Handle {
    let (profile, name) = metadata_tests::mapped(store);
    let mut entries = vec![arrival(1, &metadata_tests::profile(&profile, &name, 100))];
    entries.push(arrival(1, &bookmark_tests::space()));
    entries.extend_from_slice(pins);
    let h = begin(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(b"pin-publication", false, &entries),
    )
    .unwrap();
    h
}
fn edit(store: &mut Store<'_, '_>, id: &str, operation: u8) {
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([operation; 16]),
        expected_revision: None,
        command: Command::EditPin(phi_core::pins::Edit {
            id: LocalTabId::new(local(&store.db, id)).unwrap(),
            owner: phi_core::pins::Owner::App,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            title: Some(format!("Accepted local title {operation}")),
            url: None,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(_)
    ));
}
pub(in crate::data::tests) fn complete(
    store: &mut Store<'_, '_>,
    attempt: publish::Attempt,
    j: &journal::Journal,
    version: u64,
    code: u64,
) -> Result<publish::Progress, Error> {
    complete_outcomes(
        store,
        attempt,
        j,
        &vec![(version, code); j.artifact.record().entries.len()],
    )
}
fn complete_outcomes(
    store: &mut Store<'_, '_>,
    attempt: publish::Attempt,
    j: &journal::Journal,
    outcomes: &[(u64, u64)],
) -> Result<publish::Progress, Error> {
    assert_eq!(j.artifact.record().entries.len(), outcomes.len());
    let entries: Vec<u8> = j
        .artifact
        .record()
        .entries
        .iter()
        .zip(outcomes)
        .flat_map(|(e, &(version, code))| {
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
    store.finish_sync_commit(
        attempt,
        HttpResponse {
            headers: &[],
            received: ReceivedAt {
                wall_ms: 1000,
                monotonic_ms: store.sync_session.observed_time(),
            },
            status: 200,
            body: &[bytes(1, &entries), int(4, 0), bytes(6, b"birthday")].concat(),
        },
    )
}
pub(in crate::data::tests) fn issue(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
    operation: u8,
) -> (publish::Attempt, journal::Journal) {
    for offset in 0..16u8 {
        let prepared = match store
            .prepare_sync_next(
                store.token(),
                h,
                OperationId::from_bytes([operation + offset; 16]),
                private,
            )
            .unwrap()
        {
            Preparation::Ready(p) => p,
            Preparation::Blocked(publish::Block::MetadataPending) => continue,
            other => panic!("Pin publication: {other:?}"),
        };
        let a = store
            .issue_sync_commit(store.token(), prepared, private)
            .unwrap();
        let batches = store
            .db
            .prepare("SELECT batch_uuid FROM prepared_batches WHERE status=1")
            .unwrap()
            .query_map([], |r| r.get::<_, Vec<u8>>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let j = batches
            .into_iter()
            .map(|b| {
                journal::read(&store.db, BatchId::from_bytes(b.try_into().unwrap()))
                    .unwrap()
                    .unwrap()
            })
            .find(|j| j.artifact.record().exact_request == a.body())
            .unwrap();
        if j.artifact.record().entries[0].snapshot.key.kind == Kind::Pin {
            return (a, j);
        }
        assert_eq!(
            complete(store, a, &j, 2, 1).unwrap(),
            publish::Progress::Accepted
        );
    }
    panic!("no Pin request")
}

#[test]
fn pin_ack_preserves_exact_sent_baseline_and_later_local_content_with_a_missing_partner() {
    for later in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let original = pin("published-pin", "missing-peer", "V", 100);
        let h = drain(&mut store, &private, &proof, &[arrival(1, &original)]);
        edit(&mut store, "published-pin", 231);
        let (attempt, j) = issue(&mut store, &h, &private, 210);
        let snapshot = &j.artifact.record().entries[0].snapshot;
        assert_eq!(snapshot.key.kind, Kind::Pin);
        assert_eq!(snapshot.key.identity, key("published-pin"));
        assert_eq!(snapshot.scope_generation, Some(0));
        let sent = snapshot.projection.clone().unwrap();
        let Some(EntityKind::PinTab(p)) = PhiEntity::decode(&sent).unwrap().kind else {
            panic!()
        };
        assert_eq!(value(&p.split_partner_uuid).str(), "missing-peer");
        assert_eq!(value(&p.split_partner_uuid).updated_at_ms, 100);
        if later {
            edit(&mut store, "published-pin", 232);
        }
        assert_eq!(
            complete(&mut store, attempt, &j, 2, 1).unwrap(),
            publish::Progress::Accepted
        );
        let saved: (Vec<u8>, Vec<u8>, Option<Vec<u8>>, Vec<u8>) = store.db.query_row("SELECT server_payload,reconciled_payload,pending_outbound,pending_partner_lineage FROM entity_cursors WHERE kind=4 AND identity=?", [key("published-pin")], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap();
        assert_eq!(saved.0, sent);
        assert_eq!(saved.1, sent);
        assert_eq!(saved.2.is_some(), later);
        assert_eq!(saved.3, b"missing-peer");
        let title: String = store
            .db
            .query_row(
                "SELECT title FROM tab_rows WHERE local_id=?",
                [local(&store.db, "published-pin")],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            title,
            format!("Accepted local title {}", if later { 232 } else { 231 })
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn pin_unknown_request_reopens_and_retries_exact_bytes_before_settling_newer_intent() {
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
        &[arrival(1, &pin("unknown-pin", "", "V", 100))],
    );
    edit(&mut store, "unknown-pin", 231);
    let (attempt, first) = issue(&mut store, &h, &private, 210);
    let exact = attempt.body().to_vec();
    store.fail_sync_commit(attempt).unwrap();
    edit(&mut store, "unknown-pin", 232);
    store
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE data_settings SET scope_generation=scope_generation+1",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof, &[]);
    let (retry, restored) = issue(&mut store, &h, &private, 220);
    assert_eq!(retry.body(), exact);
    assert_eq!(restored.artifact.record(), first.artifact.record());
    assert_eq!(
        complete(&mut store, retry, &restored, 2, 1).unwrap(),
        publish::Progress::Accepted
    );
    let pending: Vec<u8> = store
        .db
        .query_row(
            "SELECT pending_outbound FROM entity_cursors WHERE kind=4 AND identity=?",
            [key("unknown-pin")],
            |r| r.get(0),
        )
        .unwrap();
    let Some(EntityKind::PinTab(p)) = PhiEntity::decode(&pending).unwrap().kind else {
        panic!()
    };
    assert_eq!(value(&p.title).str(), "Accepted local title 232");
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pin_live_receipt_and_exact_request_reopen_atomically_at_every_receipt_boundary() {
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
        app_scope(&mut store);
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &pin("atomic-pin", "missing-peer", "V", 100))],
        );
        edit(&mut store, "atomic-pin", 231);
        let (attempt, j) = issue(&mut store, &h, &private, 210);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            complete(&mut store, attempt, &j, 2, 1).is_err(),
            "{failure:?}"
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let restored = journal::read(&store.db, j.artifact.record().context.batch)
            .unwrap()
            .unwrap();
        assert_eq!(restored.artifact.record(), j.artifact.record());
        if failure == Failure::Commit {
            assert_eq!(restored.status, journal::Status::Processed);
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT server_payload FROM entity_cursors WHERE kind=4 AND identity=?",
                        [key("atomic-pin")],
                        |r| r.get::<_, Vec<u8>>(0)
                    )
                    .unwrap(),
                j.artifact.record().entries[0]
                    .snapshot
                    .projection
                    .clone()
                    .unwrap()
            );
        } else {
            assert_eq!(restored.status, journal::Status::OutcomeUnknown);
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn pin_generation_round_trip_fences_new_publication_until_a_new_round() {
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
        &[arrival(1, &pin("scope-pin", "", "V", 100))],
    );
    edit(&mut store, "scope-pin", 231);
    store
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE data_settings SET scope_generation=scope_generation+2",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let mut blocked = false;
    for operation in 210..220 {
        match store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([operation; 16]),
                &private,
            )
            .unwrap()
        {
            Preparation::Blocked(publish::Block::PinScope) => {
                blocked = true;
                break;
            }
            Preparation::Blocked(publish::Block::MetadataPending) => (),
            Preparation::Ready(p) => {
                let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
                let j = journal::read(&store.db, BatchId::from_bytes([operation; 16]))
                    .unwrap()
                    .unwrap();
                assert_ne!(j.artifact.record().entries[0].snapshot.key.kind, Kind::Pin);
                complete(&mut store, a, &j, 2, 1).unwrap();
            }
            other => panic!("Pin scope fence: {other:?}"),
        }
    }
    assert!(blocked);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM prepared_commits WHERE kind=4",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, j) = issue(&mut store, &h, &private, 220);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.scope_generation,
        Some(2)
    );
    complete(&mut store, a, &j, 2, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pin_conflict_harvests_association_then_accepts_the_actual_versioned_payload_before_retry() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let original = pin("conflict-pin", "", "V", 100);
    let h = drain(&mut store, &private, &proof, &[arrival(1, &original)]);
    edit(&mut store, "conflict-pin", 231);
    let (a, j) = issue(&mut store, &h, &private, 210);
    assert_eq!(
        complete(&mut store, a, &j, 7, 2).unwrap(),
        publish::Progress::PullRequired
    );
    let saved: (Option<Vec<u8>>,Vec<u8>,i64) = store.db.query_row("SELECT server_payload,reconciled_payload,server_version FROM entity_cursors WHERE kind=4 AND identity=?",[key("conflict-pin")],|r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    assert_eq!(saved, (None, original, 7));
    let raw = pin("conflict-pin", "", "W", 101);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"conflict-replay", false, &[arrival(8, &raw)]),
    )
    .unwrap();
    let (a, j) = issue(&mut store, &h, &private, 220);
    let s = &j.artifact.record().entries[0].snapshot;
    assert_eq!(s.base_server_version, 8);
    let Some(EntityKind::PinTab(p)) = PhiEntity::decode(s.projection.as_ref().unwrap())
        .unwrap()
        .kind
    else {
        panic!()
    };
    assert_eq!(value(&p.title).str(), "Accepted local title 231");
    assert_eq!(value(&p.rank).str(), "W");
    complete(&mut store, a, &j, 9, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pin_live_ack_after_local_deletion_keeps_the_original_decision_without_recreation() {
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
        &[arrival(1, &pin("deleted-pin", "missing-peer", "V", 100))],
    );
    edit(&mut store, "deleted-pin", 231);
    let (a, j) = issue(&mut store, &h, &private, 210);
    let id = local(&store.db, "deleted-pin");
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([232; 16]),
        expected_revision: None,
        command: Command::DeletePin(phi_core::pins::Delete {
            only_this_pane: false,
            id: LocalTabId::new(id.clone()).unwrap(),
            owner: phi_core::pins::Owner::App,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let decision: i64 = store
        .db
        .query_row(
            "SELECT delete_decided_at FROM entity_cursors WHERE kind=4 AND identity=?",
            [key("deleted-pin")],
            |r| r.get(0),
        )
        .unwrap();
    complete(&mut store, a, &j, 2, 1).unwrap();
    type Deletion = (bool, i64, Option<String>, Option<Vec<u8>>, Option<Vec<u8>>);
    let saved:Deletion=store.db.query_row("SELECT pending_delete,delete_decided_at,local_claim,pending_partner_lineage,pending_outbound FROM entity_cursors WHERE kind=4 AND identity=?",[key("deleted-pin")],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap();
    assert_eq!(saved, (true, decision, None, None, None));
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
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pin_rekey_rejections_are_durable_and_only_a_new_intent_resets_the_budget() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, mut proof) = paired(&mut store);
    app_scope(&mut store);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &pin("rekey-pin", "", "V", 100))],
    );
    edit(&mut store, "rekey-pin", 231);
    for n in 0..4u8 {
        let h = drain(&mut store, &private, &proof, &[]);
        let (a, j) = issue(&mut store, &h, &private, 150 + n * 2);
        assert_eq!(
            j.artifact.record().entries[0].snapshot.base_server_version,
            if n == 0 { 1 } else { 0 }
        );
        assert_eq!(
            complete(&mut store, a, &j, 0, 4).unwrap(),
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
                    "SELECT rejection_count FROM live_rejections WHERE kind=4",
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
    edit(&mut store, "rekey-pin", 232);
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, j) = issue(&mut store, &h, &private, 180);
    complete(&mut store, a, &j, 2, 1).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM live_rejections WHERE kind=4",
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
fn pin_invalid_reset_accepts_actual_replay_and_keeps_the_local_field_winner() {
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
        &[arrival(1, &pin("invalid-replay", "", "V", 100))],
    );
    edit(&mut store, "invalid-replay", 231);
    let (a, j) = issue(&mut store, &h, &private, 210);
    assert_eq!(
        complete(&mut store, a, &j, 0, 4).unwrap(),
        publish::Progress::RetryLater
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(8, &pin("invalid-replay", "", "W", 101))],
    );
    let (a, j) = issue(&mut store, &h, &private, 220);
    let sent = &j.artifact.record().entries[0].snapshot;
    assert_eq!(sent.base_server_version, 8);
    let Some(EntityKind::PinTab(pin)) = PhiEntity::decode(sent.projection.as_ref().unwrap())
        .unwrap()
        .kind
    else {
        panic!()
    };
    assert_eq!(value(&pin.rank).str(), "W");
    assert_eq!(value(&pin.title).str(), "Accepted local title 231");
    complete(&mut store, a, &j, 9, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pin_conflict_association_missing_from_full_replay_can_rekey_after_drain() {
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
        &[arrival(1, &pin("absent-conflict", "", "V", 100))],
    );
    edit(&mut store, "absent-conflict", 231);
    let (a, j) = issue(&mut store, &h, &private, 210);
    assert_eq!(
        complete(&mut store, a, &j, 7, 2).unwrap(),
        publish::Progress::PullRequired
    );
    assert!(
        sync::read_state(&store.db)
            .unwrap()
            .unwrap()
            .replay_in_progress
    );
    finish(
        &mut store,
        &h,
        &private,
        &page(b"absent-replay-part", true, &[]),
    )
    .unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT server_version FROM entity_cursors WHERE kind=4 AND identity=?",
                [key("absent-conflict")],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        7
    );
    finish(
        &mut store,
        &h,
        &private,
        &page(b"absent-replay-end", false, &[]),
    )
    .unwrap();
    let (a, j) = issue(&mut store, &h, &private, 220);
    let sent = &j.artifact.record().entries[0].snapshot;
    assert_eq!(sent.base_server_id, None);
    assert_eq!(sent.base_server_version, 0);
    complete(&mut store, a, &j, 8, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pin_prepared_request_cannot_dispatch_after_scope_generation_mismatch_or_busy() {
    for change in [
        "UPDATE data_settings SET scope_generation=2",
        "UPDATE data_settings SET desired_pin_scope=1",
        "UPDATE data_settings SET pending_scope_operation=zeroblob(16)",
    ] {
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
            &[arrival(1, &pin("scope-dispatch", "", "V", 100))],
        );
        edit(&mut store, "scope-dispatch", 231);
        let (prepared, batch) = (210..226)
            .find_map(|operation| {
                match store
                    .prepare_sync_next(
                        store.token(),
                        &h,
                        OperationId::from_bytes([operation; 16]),
                        &private,
                    )
                    .unwrap()
                {
                    Preparation::Blocked(publish::Block::MetadataPending) => None,
                    Preparation::Ready(p) => {
                        let batch = BatchId::from_bytes([operation; 16]);
                        let j = journal::read(&store.db, batch).unwrap().unwrap();
                        if j.artifact.record().entries[0].snapshot.key.kind == Kind::Pin {
                            return Some((p, batch));
                        }
                        let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
                        complete(&mut store, a, &j, 2, 1).unwrap();
                        None
                    }
                    other => panic!("prepare scope request: {other:?}"),
                }
            })
            .unwrap();
        store
            .commit_lifecycle(|db| {
                db.execute(change, [])?;
                Ok(())
            })
            .unwrap();
        let before = f.scan();
        let preparation = store.prepare_sync_next(
            store.token(),
            &h,
            OperationId::from_bytes([240; 16]),
            &private,
        );
        if change.contains("pending_scope_operation") {
            // Withdrawal now validates an authored scope decision. A fabricated
            // pointer is corrupt, not a legitimate dependency or permission.
            assert!(matches!(preparation, Err(Error::InvalidData)), "{change}");
        } else {
            assert!(
                matches!(
                    preparation,
                    Ok(Preparation::Blocked(publish::Block::PinScope))
                ),
                "{change}"
            );
        }
        assert_eq!(
            f.scan(),
            before,
            "blocked scope must not retire an unsent request"
        );
        assert!(
            matches!(
                store.issue_sync_commit(store.token(), prepared, &private),
                Err(Error::StaleSession)
            ),
            "{change}"
        );
        assert_eq!(f.scan(), before);
        assert_eq!(
            journal::read(&store.db, batch).unwrap().unwrap().status,
            journal::Status::Prepared
        );
        store.commit_lifecycle(|db| {
            db.execute("UPDATE data_settings SET actual_pin_scope=0,desired_pin_scope=0,pending_scope_operation=NULL",[])?;
            Ok(())
        }).unwrap();
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn pin_publication_orders_wire_keys_and_resumes_after_the_250_item_round_budget() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let mut ids = vec!["z".to_owned(), "aa".to_owned(), "b".to_owned()];
    ids.extend((0..249).map(|i| format!("pin-{i:03}")));
    let entries: Vec<_> = ids
        .iter()
        .map(|id| arrival(1, &pin(id, "", "V", 100)))
        .collect();
    let h = drain(&mut store, &private, &proof, &entries);
    edit(&mut store, "aa", 231);
    // Scale a real accepted edit's field intent over synthetic rows in one
    // fixture transaction. Requests, encryption, dispatcher and receipts below
    // execute the production path; this avoids 252 irrelevant local commands.
    let donor = local(&store.db, "aa");
    store.commit_lifecycle(|db| {
        db.execute("UPDATE tab_rows SET title=(SELECT title FROM tab_rows WHERE local_id=?1),content_intent=(SELECT content_intent FROM tab_rows WHERE local_id=?1),content_stamp=(SELECT content_stamp FROM tab_rows WHERE local_id=?1),revision=(SELECT revision FROM tab_rows WHERE local_id=?1) WHERE row_kind=3",[&donor])?;
        crate::data::pins::validate(db,header(db)?.0)?;
        Ok(())
    }).unwrap();
    ids.sort();
    let mut sent = Vec::new();
    for n in 0..10u8 {
        let (a, j) = issue(&mut store, &h, &private, 100 + n * 3);
        assert_eq!(j.artifact.record().entries.len(), 25);
        sent.extend(j.artifact.record().entries.iter().map(|e| {
            Key::decode(&e.snapshot.key.identity)
                .unwrap()
                .lineage()
                .to_owned()
        }));
        complete(&mut store, a, &j, 2, 1).unwrap();
    }
    assert_eq!(sent, ids[..250]);
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([140; 16]),
                &private
            )
            .unwrap(),
        Preparation::NoChange
    ));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, j) = issue(&mut store, &h, &private, 150);
    let last: Vec<_> = j
        .artifact
        .record()
        .entries
        .iter()
        .map(|e| {
            Key::decode(&e.snapshot.key.identity)
                .unwrap()
                .lineage()
                .to_owned()
        })
        .collect();
    assert_eq!(last, ids[250..]);
    complete(&mut store, a, &j, 2, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pin_unknown_request_settles_while_new_scope_work_is_blocked() {
    for (target, restart) in [
        (phi_core::pins::Scope::Profile, false),
        (phi_core::pins::Scope::Space, true),
    ] {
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
            &[arrival(1, &pin("scope-settle", "", "V", 100))],
        );
        edit(&mut store, "scope-settle", 231);
        let (a, first) = issue(&mut store, &h, &private, 210);
        let exact = a.body().to_vec();
        store.fail_sync_commit(a).unwrap();
        let pending = request_scope(&mut store, target);
        if restart {
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
        }
        let proof = fresh(&mut store, &private);
        let h = drain(&mut store, &private, &proof, &[]);
        let (a, j) = issue(&mut store, &h, &private, 220);
        assert_eq!(a.body(), exact);
        assert_eq!(j.artifact.record(), first.artifact.record());
        complete(&mut store, a, &j, 2, 1).unwrap();
        assert!(matches!(
            store
                .prepare_sync_next(
                    store.token(),
                    &h,
                    OperationId::from_bytes([240; 16]),
                    &private
                )
                .unwrap(),
            Preparation::Blocked(publish::Block::PinScope)
        ));
        assert_eq!(
            store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .pending,
            Some(pending.clone())
        );
        cancel_scope(&mut store, &pending);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn pin_independent_replicas_converge_after_lost_ack_with_later_title_and_concurrent_url() {
    use super::super::replica_harness as driver;
    use phi_core::wire::commits;
    for limit in [1, 25] {
        let fa = Fixture::new_replica("account", [81; 16]);
        let fb = Fixture::new_replica("account", [82; 16]);
        for f in [&fa, &fb] {
            f.connection().execute_batch("DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1").unwrap();
        }
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let ka = driver::initialize(&mut a, 111);
        let kb = driver::initialize(&mut b, 112);
        app_scope(&mut a);
        app_scope(&mut b);
        let mut server = driver::Service::default();
        server.seed_profile(&a);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        server.seed(
            commits::Kind::Pin,
            &pin("replica-pin", "missing-peer", "V", 100),
        );
        let mut ops = driver::Operations::default();
        // The seeded Pin names a split partner the service does not have: an
        // intentional missing-partner wait, asserted by the strict settle and
        // resolved at the end by supplying the partner.
        let waits: [&[u8]; 1] = [&key("replica-pin")];
        driver::settle_expecting(
            &mut [&mut a, &mut b],
            &[&ka, &kb],
            &[0, 1],
            &mut server,
            &mut ops,
            limit,
            &waits,
        );
        assert_ne!(local(&a.db, "replica-pin"), local(&b.db, "replica-pin"));
        edit(&mut a, "replica-pin", 231);
        let h = driver::pull(&mut a, &ka, &server, limit);
        let lost = driver::next(&mut a, &h, &ka, &mut ops).unwrap();
        let exact = lost.body().to_vec();
        assert_eq!(
            commits::Request::restore(&exact).unwrap().entries()[0].kind,
            commits::Kind::Pin
        );
        server.commit(lost.device_id(), lost.body());
        edit(&mut a, "replica-pin", 232);
        drop(lost);
        drop(a);
        let change = Request {
            store: b.token.store,
            operation: ops.next(),
            expected_revision: None,
            command: Command::EditPin(phi_core::pins::Edit {
                id: LocalTabId::new(local(&b.db, "replica-pin")).unwrap(),
                owner: phi_core::pins::Owner::App,
                scope_generation: phi_core::ids::Generation::new(0).unwrap(),
                title: None,
                url: Some(phi_core::bookmarks::creation::UrlInput::Serialized(
                    "https://replica.test/other-device".into(),
                )),
            }),
        };
        assert!(matches!(
            b.execute_at(b.token(), &change, date()).unwrap(),
            Outcome::Changed(_)
        ));
        driver::round(&mut b, &kb, &mut server, &mut ops, limit);
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        driver::settle_expecting(
            &mut [&mut a, &mut b],
            &[&ka, &kb],
            &[0, 1],
            &mut server,
            &mut ops,
            limit,
            &waits,
        );
        assert!(server.deliveries.iter().filter(|d| d.body == exact).count() >= 2);
        let expected = server.entities(commits::Kind::Pin);
        assert_eq!(expected.len(), 1);
        let Some(EntityKind::PinTab(p)) = &expected[0].kind else {
            panic!()
        };
        assert_eq!(value(&p.title).str(), "Accepted local title 232");
        assert_eq!(value(&p.url).str(), "https://replica.test/other-device");
        assert_eq!(value(&p.split_partner_uuid).str(), "missing-peer");
        for store in [&a, &b] {
            let saved: (Vec<u8>,Vec<u8>,Option<Vec<u8>>,Vec<u8>) = store.db.query_row("SELECT server_payload,reconciled_payload,pending_outbound,pending_partner_lineage FROM entity_cursors WHERE kind=4 AND identity=?",[key("replica-pin")],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
            assert_eq!(PhiEntity::decode(&saved.0).unwrap(), expected[0]);
            assert_eq!(saved.0, saved.1);
            assert_eq!(saved.2, None);
            assert_eq!(saved.3, b"missing-peer");
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT count(*) FROM prepared_batches WHERE status IN(0,1)",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                0
            );
        }
        // The missing partner arrives: the wait resolves and the strict
        // fixed point holds with no expected wait.
        server.seed(
            commits::Kind::Pin,
            &pin("missing-peer", "replica-pin", "W", 100),
        );
        driver::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        drop(a);
        drop(b);
        Store::open(&mut ca, &fa.path).unwrap();
        Store::open(&mut cb, &fb.path).unwrap();
    }
}

#[test]
fn pin_partial_conflict_retries_only_the_conflicted_identity_in_that_round() {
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
        &[
            arrival(1, &pin("one", "", "V", 100)),
            arrival(1, &pin("two", "", "W", 100)),
        ],
    );
    edit(&mut store, "one", 231);
    edit(&mut store, "two", 232);
    let (a, j) = issue(&mut store, &h, &private, 210);
    assert_eq!(j.artifact.record().entries.len(), 2);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.key.identity,
        key("one")
    );
    assert_eq!(
        complete_outcomes(&mut store, a, &j, &[(2, 1), (7, 2)]).unwrap(),
        publish::Progress::PullRequired
    );
    edit(&mut store, "one", 233);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"partial-conflict",
            false,
            &[arrival(8, &pin("two", "", "Z", 101))],
        ),
    )
    .unwrap();
    let (a, j) = issue(&mut store, &h, &private, 220);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.key.identity,
        key("two")
    );
    complete(&mut store, a, &j, 9, 1).unwrap();
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([225; 16]),
                &private
            )
            .unwrap(),
        Preparation::NoChange
    ));
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, j) = issue(&mut store, &h, &private, 240);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.key.identity,
        key("one")
    );
    complete(&mut store, a, &j, 3, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pin_size_rejection_preserves_ordered_child_snapshots_and_later_intent_after_restart() {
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
        &[
            arrival(1, &pin("one", "", "V", 100)),
            arrival(1, &pin("two", "", "W", 100)),
        ],
    );
    edit(&mut store, "one", 231);
    edit(&mut store, "two", 232);
    let (a, root) = issue(&mut store, &h, &private, 210);
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../compatibility/sync-transport.json")).unwrap();
    let rejection = serde_json::to_vec(
        &fixture["cases"]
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
    for i in 0..2 {
        let (a, j) = issue(&mut store, &h, &private, 220 + i as u8 * 3);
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
            edit(&mut store, "one", 233);
        }
        complete(&mut store, a, &j, 2, 1).unwrap();
    }
    assert!(store.db.query_row("SELECT pending_outbound IS NOT NULL FROM entity_cursors WHERE kind=4 AND identity=?",[key("one")],|r|r.get::<_,bool>(0)).unwrap());
    assert!(!store.db.query_row("SELECT pending_outbound IS NOT NULL FROM entity_cursors WHERE kind=4 AND identity=?",[key("two")],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pin_publication_requires_accepted_history_and_retains_server_only_baselines_on_rejection() {
    for code in [0, 2, 4] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let original = pin("history-pin", "", "V", 100);
        let h = drain(&mut store, &private, &proof, &[arrival(1, &original)]);
        edit(&mut store, "history-pin", 231);
        let entity = phi_core::sync::prepared::EntityKey {
            kind: Kind::Pin,
            identity: key("history-pin"),
        };
        let snapshot = crate::data::pins::publication::snapshot(&store.db, &entity)
            .unwrap()
            .unwrap();
        store.commit_lifecycle(|db| {
            db.execute("UPDATE entity_cursors SET reconciled_payload=NULL,reconciled_provenance=NULL WHERE kind=4 AND identity=?",[&entity.identity])?;
            if code==0 {
                db.execute("UPDATE entity_cursors SET server_id=NULL,server_version=0,server_payload=NULL,server_provenance=NULL,pending_outbound=? WHERE kind=4 AND identity=?",params![snapshot.projection,entity.identity])?;
            }
            crate::data::pins::validate(db,header(db)?.0)?;
            Ok(())
        }).unwrap();
        if code == 0 {
            // A local cursor/seed is not accepted ownership evidence. The
            // separate first-claim/P4 owner must admit this state explicitly.
            assert!(
                crate::data::pins::publication::snapshot(&store.db, &entity)
                    .unwrap()
                    .is_none()
            );
        } else {
            let (a, j) = issue(&mut store, &h, &private, 210);
            complete(&mut store, a, &j, 7, code).unwrap();
            let retained:(Vec<u8>,i64) = store.db.query_row("SELECT reconciled_payload,reconciled_provenance FROM entity_cursors WHERE kind=4 AND identity=?",[&entity.identity],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
            assert_eq!(retained, (original, 3));
            let h = if code == 2 {
                finish(
                    &mut store,
                    &h,
                    &private,
                    &page(
                        b"history-replay",
                        false,
                        &[arrival(8, &pin("history-pin", "", "W", 101))],
                    ),
                )
                .unwrap();
                h
            } else {
                drain(&mut store, &private, &proof, &[])
            };
            let (a, j) = issue(&mut store, &h, &private, 220);
            assert_eq!(
                j.artifact.record().entries[0].snapshot.base_server_version,
                if code == 2 { 8 } else { 0 }
            );
            complete(&mut store, a, &j, 9, 1).unwrap();
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
