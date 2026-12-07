//! Initial local reservations remain distinct from accepted remote claims.
use super::super::retired_scope_tests::{empty_round, retire_metadata, settle_scope_setting};
use super::*;

pub(in crate::data::tests) fn scope_request(
    store: &mut Store<'_, '_>,
    target: phi_core::pins::Scope,
    operation: u8,
) -> Request {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([operation; 16]),
        expected_revision: None,
        command: Command::ChangePinScope(phi_core::pins::scope::ChangeScope {
            source: state.actual,
            target,
            generation: state.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    };
    let result = store.execute_at(store.token(), &request, date()).unwrap();
    assert!(matches!(result, Outcome::PinScopeRequested { .. }));
    Request {
        store: store.token.store,
        operation: OperationId::from_bytes([operation + 2; 16]),
        expected_revision: None,
        command: Command::ApplyPinScope(phi_core::pins::scope::ApplyScope {
            transition: request.operation,
            desired_revision: result.revision(),
        }),
    }
}
fn prepared(
    store: &mut Store<'_, '_>,
    pair: bool,
) -> (
    DevicePrivateKey,
    DeviceAuthorization,
    Vec<LocalTabId>,
    sync::Handle,
    publish::Prepared,
) {
    let (private, proof) = paired(store);
    app_scope(store);
    let h = drain(store, &private, &proof, &[]);
    claim_tests::settle_empty(store, &h, &private);
    let ids = claim_tests::create(store, if pair { 2 } else { 1 }, pair, 230);
    let h = empty_round(store, &private, &proof);
    let Preparation::Ready(prepared) = store
        .prepare_sync_next(
            store.token(),
            &h,
            OperationId::from_bytes([210; 16]),
            &private,
        )
        .unwrap()
    else {
        panic!("initial reservation")
    };
    (private, proof, ids, h, prepared)
}

pub(in crate::data::tests) fn pending(
    store: &mut Store<'_, '_>,
    pair: bool,
) -> (
    DevicePrivateKey,
    DeviceAuthorization,
    Vec<LocalTabId>,
    Request,
) {
    let (private, proof, ids, h, _) = prepared(store, pair);
    let original = journal::read(&store.db, BatchId::from_bytes([210; 16]))
        .unwrap()
        .unwrap();
    let sent = &original.artifact.record().entries[0].snapshot;
    assert_eq!(sent.base_server_version, 0);
    let lineage = Key::decode(&sent.key.identity).unwrap();
    edit(store, lineage.lineage(), 205);
    let apply = scope_request(store, phi_core::pins::Scope::Profile, 242);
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
    assert_eq!(
        journal::read(&store.db, BatchId::from_bytes([210; 16]))
            .unwrap()
            .unwrap()
            .status,
        journal::Status::WithdrawnUnsent
    );
    (private, proof, ids, apply)
}

#[test]
fn initial_reservation_scope_preserves_unsent_identity_and_latest_content() {
    for pair in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, ids, apply) = pending(&mut store, pair);
        let cursors = cursor_images(&store.db);
        let rows = source_images(&store.db, &ids);
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(result, Outcome::Changed(_)), "{pair}: {result:?}");
        assert_eq!(cursor_images(&store.db), cursors);
        assert_eq!(source_images(&store.db, &ids), rows);
        assert_eq!(store.db.query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3 AND title='Accepted local title 205'",[],|r|r.get::<_,i64>(0)).unwrap(),2);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(cursor_images(&store.db), cursors);
        let proof = fresh(&mut store, &private);
        settle_scope_setting(&mut store, &private, &proof, 250);
        let h = empty_round(&mut store, &private, &proof);
        let (attempt, target) = issue(&mut store, &h, &private, 220);
        assert_eq!(target.artifact.record().entries.len(), ids.len());
        for entry in &target.artifact.record().entries {
            let s = &entry.snapshot;
            assert!(matches!(
                Key::decode(&s.key.identity).unwrap().owner(),
                PinOwner::Profile(_)
            ));
            assert_eq!(s.base_server_version, 0);
            assert!(
                !ids.iter()
                    .any(|id| s.local_claim.as_deref() == Some(id.as_str()))
            );
        }
        complete(&mut store, attempt, &target, 1, 1).unwrap();
        assert_eq!(source_images(&store.db, &ids), rows);
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
    }
}

pub(super) fn cursor_images(db: &Connection) -> Vec<Vec<rusqlite::types::Value>> {
    let mut q = db
        .prepare("SELECT * FROM entity_cursors WHERE kind=4 ORDER BY identity")
        .unwrap();
    let columns = q.column_count();
    q.query_map([], |r| (0..columns).map(|i| r.get(i)).collect())
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
pub(super) fn source_images(
    db: &Connection,
    ids: &[LocalTabId],
) -> Vec<Vec<rusqlite::types::Value>> {
    let mut q = db
        .prepare("SELECT * FROM tab_rows WHERE local_id=?")
        .unwrap();
    let columns = q.column_count();
    ids.iter()
        .map(|id| {
            q.query_row([id.as_str()], |r| (0..columns).map(|i| r.get(i)).collect())
                .unwrap()
        })
        .collect()
}

#[test]
fn initial_reservation_scope_return_preserves_the_owner_and_resumes_publication() {
    use phi_core::pins::scope::repair::{Action, Choice, Decision};
    for (pair, keep, retire_first, corrupt) in [
        (false, false, false, None),
        (false, true, false, None),
        (true, false, false, None),
        (false, false, true, None),
        (false, false, true, Some(0)),
        (false, false, true, Some(1)),
        (false, false, true, Some(2)),
        (false, false, true, Some(3)),
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof, ids, forward) = pending(&mut store, pair);
        let original = journal::read(&store.db, BatchId::from_bytes([210; 16]))
            .unwrap()
            .unwrap();
        let mut rows = source_images(&store.db, &ids);
        let forward_result = store.execute_at(store.token(), &forward, date()).unwrap();
        assert!(matches!(forward_result, Outcome::Changed(_)));
        settle_scope_setting(&mut store, &private, &proof, 250);
        let h = empty_round(&mut store, &private, &proof);
        let (a, j) = issue(&mut store, &h, &private, 220);
        complete(&mut store, a, &j, 1, 1).unwrap();
        if retire_first {
            retire_metadata(&mut store);
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
            // Metadata retirement legitimately saves the former cursor carrier
            // into the row seed. The following scope Apply must preserve it.
            rows = source_images(&store.db, &ids);
        }
        let back = scope_request(&mut store, phi_core::pins::Scope::App, 245);
        let case = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .expect("initial target is occupied by its original row");
        let decision = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([246; 16]),
            expected_revision: None,
            command: Command::RecordPinRepairDecision(Decision {
                case: case.case,
                evidence_digest: case.digest,
                generation: case.pending.intent.generation,
                sources: case.sources.clone(),
                choices: case
                    .contributions
                    .iter()
                    .cloned()
                    .map(|contribution| Choice {
                        contribution,
                        action: if keep {
                            Action::KeepNew { partner: None }
                        } else {
                            Action::Archive
                        },
                    })
                    .collect(),
            }),
        };
        assert!(matches!(
            store.execute_at(store.token(), &decision, date()).unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = (!retire_first).then(|| fresh(&mut store, &private));
        let result = store.execute_at(store.token(), &back, date()).unwrap();
        assert!(
            matches!(result, Outcome::Changed(_)),
            "{pair}/{keep}: {result:?}"
        );
        assert_eq!(source_images(&store.db, &ids), rows);
        if let Some(proof) = proof {
            settle_scope_setting(&mut store, &private, &proof, 251);
            let h = empty_round(&mut store, &private, &proof);
            let (attempt, resumed) = issue(&mut store, &h, &private, 225);
            for old in &original.artifact.record().entries {
                let sent = resumed
                    .artifact
                    .record()
                    .entries
                    .iter()
                    .find(|e| e.snapshot.key == old.snapshot.key)
                    .expect("the original reservation must remain publishable");
                assert_eq!(sent.snapshot.local_claim, old.snapshot.local_claim);
                assert_eq!(sent.snapshot.base_server_id, None);
                assert_eq!(sent.snapshot.base_server_version, 0);
                assert_eq!(sent.snapshot.scope_generation, Some(2));
            }
            complete(&mut store, attempt, &resumed, 1, 1).unwrap();
            retire_metadata(&mut store);
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let index = crate::data::pins::choice_reservations::capture(&store.db).unwrap();
        for entry in &original.artifact.record().entries {
            let local = LocalTabId::new(entry.snapshot.local_claim.clone().unwrap()).unwrap();
            let key = Key::decode(&entry.snapshot.key.identity).unwrap();
            assert!(!index.blocks(&local, &key));
            assert!(index.blocks(&LocalTabId::new("unrelated-row".into()).unwrap(), &key));
        }
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &back, date()).unwrap(),
            result
        );
        assert_eq!(
            store.execute_at(store.token(), &forward, date()).unwrap(),
            forward_result
        );
        assert_eq!(f.scan(), before);
        if let Some(corrupt) = corrupt {
            use sha2::{Digest, Sha256};
            let mut raw: Vec<u8> = store
                .db
                .query_row(
                    "SELECT evidence FROM lifecycle_journals WHERE kind=31 AND target_identity=?",
                    [back.operation.as_bytes().as_slice()],
                    |r| r.get(0),
                )
                .unwrap();
            let prefix = b"phi-pin-scope-conversion-v19\0";
            assert!(raw.starts_with(prefix));
            let inner = prefix.len() + 8;
            let n = u64::from_be_bytes(raw[prefix.len()..inner].try_into().unwrap()) as usize;
            if corrupt == 0 {
                raw = raw[inner..inner + n].to_vec();
                let magic =
                    std::str::from_utf8(&raw[..raw.iter().position(|b| *b == 0).unwrap()]).unwrap();
                let version: i64 = magic.rsplit('v').next().unwrap().parse().unwrap();
                store.db.execute("UPDATE lifecycle_journals SET format_version=? WHERE kind=31 AND target_identity=?",params![version,back.operation.as_bytes().as_slice()]).unwrap();
            } else {
                let entry = inner + n + 8;
                let offset = match corrupt {
                    1 => entry + 16,
                    2 => {
                        // Original local ID, after exact original key.
                        let key_size =
                            u64::from_be_bytes(raw[entry + 56..entry + 64].try_into().unwrap())
                                as usize;
                        entry + 64 + key_size + 8
                    }
                    _ => raw.len() - 1, // Original physical revision.
                };
                raw[offset] ^= 1;
            }
            store.db.execute("UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=31 AND target_identity=?",params![raw,Sha256::digest(&raw).as_slice(),back.operation.as_bytes().as_slice()]).unwrap();
            let before = f.scan();
            assert!(
                store.execute_at(store.token(), &back, date()).is_err(),
                "{corrupt}"
            );
            assert_eq!(f.scan(), before);
            drop(store);
            assert!(Store::open(&mut control, &f.path).is_err(), "{corrupt}");
        }
    }
}

#[test]
fn initial_reservation_scope_has_atomic_rows_cursors_history_and_receipt() {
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
        let (_, _, ids, apply) = pending(&mut store, true);
        let cursors = cursor_images(&store.db);
        let rows = source_images(&store.db, &ids);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store.execute_at(store.token(), &apply, date()).is_err(),
            "{failure:?}"
        );
        drop(store);
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(
            matches!(result, Outcome::Changed(_)),
            "{failure:?}: {result:?}"
        );
        assert_eq!(cursor_images(&store.db), cursors);
        assert_eq!(source_images(&store.db, &ids), rows);
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn initial_reservation_scope_requires_the_original_unsent_request_proof() {
    for corrupt in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (_, _, _, apply) = pending(&mut store, false);
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        let sql = match corrupt {
            0 => "UPDATE prepared_batches SET response=NULL WHERE batch_uuid=?",
            1 => "UPDATE prepared_batches SET request_digest=zeroblob(32) WHERE batch_uuid=?",
            _ => "UPDATE prepared_batches SET status=0,response=NULL WHERE batch_uuid=?",
        };
        store.db.execute(sql, [[210u8; 16].as_slice()]).unwrap();
        let before = f.scan();
        assert!(store.execute_at(store.token(), &apply, date()).is_err());
        assert_eq!(f.scan(), before);
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err());
    }
}

#[test]
fn initial_reservation_scope_recovers_actual_process_exits() {
    for phase in ["uncommitted", "committed"] {
        let f = Fixture::new();
        let (apply, queue) = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let apply = pending(&mut store, true).3;
            (apply, cursor_images(&store.db))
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
        assert_eq!(cursor_images(&store.db), queue);
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn initial_reservation_scope_keeps_unknown_outcomes_with_the_request_owner() {
    use crate::data::pin_scope::follower::{Progress, Trigger};
    for restart in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, ids, _, reservation) = prepared(&mut store, true);
        let attempt = store
            .issue_sync_commit(store.token(), reservation, &private)
            .unwrap();
        let original = journal::read(&store.db, BatchId::from_bytes([210; 16]))
            .unwrap()
            .unwrap();
        let apply = scope_request(&mut store, phi_core::pins::Scope::Profile, 242);
        let before = f.scan();
        assert!(matches!(
            store
                .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
                .unwrap(),
            Progress::Waiting(_)
        ));
        assert_eq!(f.scan(), before);
        let attempt = if restart {
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
            let proof = fresh(&mut store, &private);
            let h = empty_round(&mut store, &private, &proof);
            let (attempt, retry) = issue(&mut store, &h, &private, 215);
            assert_eq!(retry.artifact.record(), original.artifact.record());
            assert_eq!(attempt.body(), original.artifact.request().body());
            attempt
        } else {
            attempt
        };
        complete(&mut store, attempt, &original, 1, 1).unwrap();
        let before = source_images(&store.db, &ids);
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        assert_eq!(source_images(&store.db, &ids), before);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn initial_reservation_scope_preserves_size_rejected_parent_and_unsent_children() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof, ids, _, reservation) = prepared(&mut store, true);
    let a = store
        .issue_sync_commit(store.token(), reservation, &private)
        .unwrap();
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../compatibility/sync-transport.json")).unwrap();
    let response = serde_json::to_vec(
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
                    body: &response
                }
            )
            .unwrap(),
        publish::Progress::RetryLater
    );
    let root = journal::read(&store.db, BatchId::from_bytes([210; 16]))
        .unwrap()
        .unwrap();
    assert_eq!(root.status, journal::Status::Rebatched);
    let key = Key::decode(&root.artifact.record().entries[0].snapshot.key.identity).unwrap();
    edit(&mut store, key.lineage(), 205);
    let apply = scope_request(&mut store, phi_core::pins::Scope::Profile, 242);
    let h = empty_round(&mut store, &private, &proof);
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
    let children = store
        .db
        .prepare(
            "SELECT batch_uuid FROM prepared_batches WHERE parent_batch_uuid=? ORDER BY batch_uuid",
        )
        .unwrap()
        .query_map([[210u8; 16].as_slice()], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(children.len(), 2);
    for child in children {
        let j = journal::read(&store.db, BatchId::from_bytes(child.try_into().unwrap()))
            .unwrap()
            .unwrap();
        assert!(
            matches!(
                j.status,
                journal::Status::AbandonedUnsent | journal::Status::WithdrawnUnsent
            ),
            "{:?}",
            j.status
        );
        assert_eq!(j.attempt, 0);
    }
    let cursors = cursor_images(&store.db);
    let rows = source_images(&store.db, &ids);
    let result = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
    assert_eq!(cursor_images(&store.db), cursors);
    assert_eq!(source_images(&store.db, &ids), rows);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        result
    );
    // Parent authority remains mandatory even though each child was unsent.
    store
        .db
        .execute(
            "UPDATE prepared_batches SET response=NULL WHERE batch_uuid=?",
            [[210u8; 16].as_slice()],
        )
        .unwrap();
    let before = f.scan();
    assert!(store.execute_at(store.token(), &apply, date()).is_err());
    assert_eq!(f.scan(), before);
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_err());
}

#[test]
fn initial_reservation_scope_rejects_rehashed_original_request_substitutions() {
    use sha2::{Digest, Sha256};
    for corrupt in 0..5 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (_, _, _, apply) = pending(&mut store, false);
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
        let prefix = b"phi-pin-retained-initial-v1\0";
        let begin = raw.windows(prefix.len()).position(|v| v == prefix).unwrap();
        let mut at = begin + prefix.len() + 16;
        fn skip(raw: &[u8], at: &mut usize) {
            let n = u64::from_be_bytes(raw[*at..*at + 8].try_into().unwrap()) as usize;
            *at += 8 + n;
        }
        skip(&raw, &mut at); // birthday
        let epoch = at;
        at += 16; // epoch and capture cutoff
        skip(&raw, &mut at); // exact key
        skip(&raw, &mut at); // complete registered cursor
        let offset = match corrupt {
            0 => at,
            1 => at + 16,
            2 => at + 49 + 7,
            3 => at + 57 + 7,
            _ => epoch + 7,
        };
        raw[offset] ^= 1;
        store.db.execute("UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=31 AND target_identity=?",params![raw,Sha256::digest(&raw).as_slice(),apply.operation.as_bytes().as_slice()]).unwrap();
        let before = f.scan();
        assert!(
            store.execute_at(store.token(), &apply, date()).is_err(),
            "{corrupt}"
        );
        assert_eq!(f.scan(), before);
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{corrupt}");
    }
}

#[test]
fn initial_reservation_scope_cancellation_keeps_the_same_first_publication_identity() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof, ids, apply) = pending(&mut store, true);
    let original = journal::read(&store.db, BatchId::from_bytes([210; 16]))
        .unwrap()
        .unwrap();
    let Command::ApplyPinScope(pending) = &apply.command else {
        panic!()
    };
    let cancel = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([245; 16]),
        expected_revision: None,
        command: Command::CancelPinScope(phi_core::pins::scope::CancelScope {
            transition: pending.transition,
            desired_revision: pending.desired_revision,
        }),
    };
    let cursors = cursor_images(&store.db);
    let rows = source_images(&store.db, &ids);
    let result = store.execute_at(store.token(), &cancel, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)));
    assert_eq!(cursor_images(&store.db), cursors);
    assert_eq!(source_images(&store.db, &ids), rows);
    settle_scope_setting(&mut store, &private, &proof, 250);
    let h = empty_round(&mut store, &private, &proof);
    let (attempt, resumed) = issue(&mut store, &h, &private, 220);
    for sent in &resumed.artifact.record().entries {
        let old = original
            .artifact
            .record()
            .entries
            .iter()
            .find(|e| e.snapshot.key == sent.snapshot.key)
            .unwrap();
        assert_eq!(sent.snapshot.local_claim, old.snapshot.local_claim);
        assert_eq!(sent.snapshot.scope_generation, Some(1));
        assert_eq!(sent.snapshot.base_server_id, None);
        assert_eq!(sent.snapshot.base_server_version, 0);
    }
    assert_eq!(resumed.artifact.record().entries.len(), ids.len());
    complete(&mut store, attempt, &resumed, 1, 1).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan();
    assert_eq!(
        store.execute_at(store.token(), &cancel, date()).unwrap(),
        result
    );
    assert_eq!(f.scan(), before);
}

#[path = "data_sync_accept_g2_a8_tests.rs"]
mod accept_g2_a8;
