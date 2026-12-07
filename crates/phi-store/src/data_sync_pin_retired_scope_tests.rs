//! Typed retired identities survive cursor removal and enrollment retirement.
use super::super::orphan_tests::{hide, owned, space, space_scope};
use super::*;
use phi_core::{pins::Scope, sync::space_deletion::RETENTION_MS};

#[path = "data_sync_accept_g2_tests.rs"]
mod accept_g2;
#[path = "data_sync_accept_g7_tests.rs"]
mod accept_g7;
#[path = "data_sync_pin_pending_delete_scope_tests.rs"]
mod pending_delete_tests;
#[path = "data_sync_pin_terminal_scope_tests.rs"]
mod terminal_tests;
#[path = "data_pin_scope_wait_tests.rs"]
mod wait_tests;

#[test]
fn scope_retains_terminal_cursor_without_expiring_it_or_waiting_for_retention_age() {
    for remote in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (apply, _, _) = terminal_pending(&mut store, remote, true);
        let before = terminal_row(&store.db);
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(
            matches!(result, Outcome::Changed(_)),
            "remote={remote}: {result:?}"
        );
        assert_eq!(terminal_row(&store.db), before);
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM lifecycle_journals WHERE kind=28",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0,
            "conversion must not fabricate an expiry"
        );
        let after = f.scan();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), after);
    }
}

pub(in crate::data::tests) fn terminal_pending(
    store: &mut Store<'_, '_>,
    remote: bool,
    populated: bool,
) -> (Request, DevicePrivateKey, DeviceAuthorization) {
    let (private, proof) = paired(store);
    app_scope(store);
    let mut inputs = vec![arrival(1, &pin("terminal-scope", "", "V", 100))];
    if populated {
        inputs.push(arrival(1, &pin("survivor", "", "W", 110)));
    }
    let h = drain(store, &private, &proof, &inputs);
    claim_tests::settle_empty(store, &h, &private);
    if remote {
        land(
            store,
            &private,
            &proof,
            b"terminal-scope-death",
            &[deletion_tests::death("terminal-scope", 2)],
        );
    } else {
        let request = Request {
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
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::Changed(_)
        ));
        let h = empty_round(store, &private, &proof);
        let (attempt, journal) = issue(store, &h, &private, 210);
        assert_eq!(
            complete(store, attempt, &journal, 2, 1).unwrap(),
            publish::Progress::Accepted
        );
    }
    (
        terminal_scope_request(store, Scope::Profile),
        private,
        proof,
    )
}

fn terminal_scope_request(store: &mut Store<'_, '_>, target: Scope) -> Request {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([242; 16]),
        expected_revision: None,
        command: Command::ChangePinScope(phi_core::pins::scope::ChangeScope {
            source: state.actual,
            target,
            generation: state.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    };
    let changed = store.execute_at(store.token(), &request, date()).unwrap();
    Request {
        store: store.token.store,
        operation: OperationId::from_bytes([244; 16]),
        expected_revision: None,
        command: Command::ApplyPinScope(phi_core::pins::scope::ApplyScope {
            transition: request.operation,
            desired_revision: changed.revision(),
        }),
    }
}

fn terminal_row(db: &Connection) -> Vec<Vec<rusqlite::types::Value>> {
    let mut q = db
        .prepare("SELECT * FROM entity_cursors WHERE kind=4 AND identity=?")
        .unwrap();
    let columns = q.column_count();
    q.query_map([key("terminal-scope")], |r| {
        (0..columns).map(|i| r.get(i)).collect()
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

pub(in crate::data::tests) fn empty_round(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> sync::Handle {
    let h = begin(store, private, proof);
    finish(store, &h, private, &page(b"retired-scope", false, &[])).unwrap();
    h
}
pub(in crate::data::tests) fn retire_metadata(store: &mut Store<'_, '_>) {
    let cleanup = OperationId::from_bytes([248; 16]);
    store
        .stage_sync_cleanup(
            store.token(),
            cleanup,
            OperationId::from_bytes([191; 16]),
            crate::data::cleanup::Mode::Reconfigure,
        )
        .unwrap();
    crate::data::tests::cleanup_tests::quiesce(store, cleanup);
    store
        .retire_local_sync_metadata(store.token(), cleanup)
        .unwrap();
}
pub(in crate::data::tests) fn settle_scope_setting(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    operation: u8,
) {
    let h = empty_round(store, private, proof);
    let Preparation::Ready(prepared) = store
        .prepare_sync_next(
            store.token(),
            &h,
            OperationId::from_bytes([operation; 16]),
            private,
        )
        .unwrap()
    else {
        panic!("pending scope setting")
    };
    let attempt = store
        .issue_sync_commit(store.token(), prepared, private)
        .unwrap();
    let batch: Vec<u8> = store
        .db
        .query_row(
            "SELECT batch_uuid FROM prepared_batches WHERE status=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let journal = journal::read(&store.db, BatchId::from_bytes(batch.try_into().unwrap()))
        .unwrap()
        .unwrap();
    assert!(
        journal
            .artifact
            .record()
            .entries
            .iter()
            .all(|e| e.snapshot.key.kind == Kind::Settings)
    );
    let outcomes: Vec<_> = journal
        .artifact
        .record()
        .entries
        .iter()
        .map(|e| {
            (
                u64::try_from(e.snapshot.base_server_version).unwrap() + 1,
                1,
            )
        })
        .collect();
    complete_outcomes(store, attempt, &journal, &outcomes).unwrap();
}
fn setup_runtime(
    store: &mut Store<'_, '_>,
    mode: u8,
    populated: bool,
    cleanup: bool,
) -> (Request, DevicePrivateKey, DeviceAuthorization) {
    let (private, proof) = paired(store);
    if mode < 2 {
        app_scope(store);
        let mut inputs = vec![arrival(1, &pin("retired", "", "V", 100))];
        if populated {
            inputs.push(arrival(1, &pin("survivor", "", "W", 110)));
        }
        let h = drain(store, &private, &proof, &inputs);
        if mode == 0 {
            let request = Request {
                store: store.token.store,
                operation: OperationId::from_bytes([231; 16]),
                expected_revision: None,
                command: Command::DeletePin(phi_core::pins::Delete {
                    only_this_pane: false,
                    id: LocalTabId::new(local(&store.db, "retired")).unwrap(),
                    owner: phi_core::pins::Owner::App,
                    scope_generation: phi_core::ids::Generation::new(0).unwrap(),
                }),
            };
            assert!(matches!(
                store.execute_at(store.token(), &request, date()).unwrap(),
                Outcome::Changed(_)
            ));
            let (attempt, journal) = issue(store, &h, &private, 210);
            complete(store, attempt, &journal, 2, 1).unwrap();
        } else {
            land(
                store,
                &private,
                &proof,
                b"remote-death",
                &[deletion_tests::death("retired", 2)],
            );
        }
        let deleted: i64 = store
            .db
            .query_row(
                "SELECT deleted_at_ms FROM entity_cursors WHERE kind=4 AND identity=?",
                [key("retired")],
                |r| r.get(0),
            )
            .unwrap();
        let h = empty_round(store, &private, &proof);
        assert_eq!(
            store
                .sweep_sync_pin_cursor_retention(store.token(), &h, deleted + RETENTION_MS + 1)
                .unwrap()
                .expired,
            1
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM lifecycle_journals WHERE kind=28",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
    } else {
        space_scope(store);
        let raw = owned("retired", PinOwner::Space("dying-space".into()));
        let mut inputs = vec![arrival(1, &space())];
        if mode == 3 {
            inputs.push(arrival(1, &raw));
        }
        drain(store, &private, &proof, &inputs);
        let h = begin(store, &private, &proof);
        hide(store, &h, &private);
        if mode == 2 {
            land(store, &private, &proof, b"dead-owner", &[arrival(1, &raw)]);
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT count(*) FROM lifecycle_journals WHERE kind=27",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                1
            );
        }
        let h = empty_round(store, &private, &proof);
        assert_eq!(
            store
                .sweep_sync_space_retention(store.token(), &h, 1001 + RETENTION_MS)
                .unwrap()
                .purged,
            1
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM lifecycle_journals WHERE kind=29",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
    }
    if cleanup {
        retire_metadata(store);
    }
    assert!(
        store
            .db
            .query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=?)",
                [Key::new(
                    "retired".into(),
                    if mode < 2 {
                        PinOwner::App
                    } else {
                        PinOwner::Space("dying-space".into())
                    }
                )
                .unwrap()
                .encode()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let choice = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([242; 16]),
        expected_revision: None,
        command: Command::ChangePinScope(phi_core::pins::scope::ChangeScope {
            source: state.actual,
            target: if mode < 2 { Scope::Profile } else { Scope::App },
            generation: state.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    };
    let result = store.execute_at(store.token(), &choice, date()).unwrap();
    assert!(
        matches!(result, Outcome::PinScopeRequested { .. }),
        "{result:?}"
    );
    let apply = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([244; 16]),
        expected_revision: None,
        command: Command::ApplyPinScope(phi_core::pins::scope::ApplyScope {
            transition: choice.operation,
            desired_revision: result.revision(),
        }),
    };
    (apply, private, proof)
}
fn setup(
    store: &mut Store<'_, '_>,
    mode: u8,
    populated: bool,
) -> (Request, DevicePrivateKey, DeviceAuthorization) {
    setup_runtime(store, mode, populated, mode != 0)
}
pub(in crate::data::tests) fn ready(store: &mut Store<'_, '_>, mode: u8) -> Request {
    setup(store, mode, false).0
}
fn history(db: &Connection) -> Vec<Vec<rusqlite::types::Value>> {
    db.prepare("SELECT * FROM lifecycle_journals WHERE kind BETWEEN 24 AND 29 ORDER BY kind,operation_uuid").unwrap().query_map([], |r| (0..r.as_ref().column_count()).map(|i| r.get(i)).collect()).unwrap().collect::<Result<_, _>>().unwrap()
}

#[test]
fn retired_pin_scope_history_is_reserved_after_actual_cursor_retirement() {
    for (mode, populated) in [(0, false), (0, true), (1, false), (2, false), (3, false)] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let request = setup(&mut store, mode, populated).0;
        let saved = history(&store.db);
        let result = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(
            matches!(result, Outcome::Changed(_)),
            "mode={mode}: {result:?}"
        );
        assert_eq!(history(&store.db), saved);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            result
        );
        assert_eq!(history(&store.db), saved);
        assert_eq!(f.scan(), before);
    }
}

fn count_at(raw: &[u8], at: &mut usize) -> usize {
    let count = u64::from_be_bytes(raw[*at..*at + 8].try_into().unwrap()) as usize;
    *at += 8;
    count
}
fn retired_offset(raw: &[u8]) -> (std::ops::Range<usize>, usize) {
    let mut at = b"phi-pin-scope-conversion-v14\0".len();
    assert!(raw.starts_with(b"phi-pin-scope-conversion-v14\0"));
    let length = count_at(raw, &mut at);
    let inner = at..at + length;
    at += length;
    assert_eq!(count_at(raw, &mut at), 0); // No stable repair in these fixtures.
    for _ in 0..count_at(raw, &mut at) {
        at += 16 + 32 + 8;
        for _ in 0..2 {
            let length = count_at(raw, &mut at);
            at += length;
        }
    }
    assert!(count_at(raw, &mut at) > 0);
    (inner, at)
}

#[test]
fn retired_pin_scope_history_rejects_stripped_substituted_and_rehashed_references() {
    for mode in 0..4 {
        for fault in 0..8 {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let request = ready(&mut store, mode);
            assert!(matches!(
                store.execute_at(store.token(), &request, date()).unwrap(),
                Outcome::Changed(_)
            ));
            let mut raw: Vec<u8> = store
                .db
                .query_row(
                    "SELECT evidence FROM lifecycle_journals WHERE kind=31 AND target_identity=?",
                    [request.operation.as_bytes().as_slice()],
                    |r| r.get(0),
                )
                .unwrap();
            let (inner, entry) = retired_offset(&raw);
            let kind = raw[entry];
            let id = raw[entry + 1..entry + 17].to_vec();
            match fault {
                0 => {
                    store
                        .db
                        .execute(
                            "DELETE FROM lifecycle_journals WHERE kind=? AND operation_uuid=?",
                            params![kind, id],
                        )
                        .unwrap();
                }
                1 => raw[entry + 17] ^= 1,
                2 => raw[entry + 1] ^= 1,
                3 => raw[entry] = if kind == 27 { 29 } else { 27 },
                4 => {
                    raw = raw[inner].to_vec();
                    // The A27 order wrapper (v22) around the v7 body.
                    assert!(
                        crate::data::tests::v22_body(&raw)
                            .starts_with(b"phi-pin-scope-conversion-v7\0")
                    );
                    store.db.execute("UPDATE lifecycle_journals SET format_version=22 WHERE kind=31 AND target_identity=?", [request.operation.as_bytes().as_slice()]).unwrap();
                }
                5 if mode == 0 => {
                    raw[..b"phi-pin-scope-conversion-v13\0".len()]
                        .copy_from_slice(b"phi-pin-scope-conversion-v13\0");
                    raw.truncate(entry - 8);
                    store.db.execute("UPDATE lifecycle_journals SET format_version=13 WHERE kind=31 AND target_identity=?", [request.operation.as_bytes().as_slice()]).unwrap();
                }
                5 => {
                    raw[entry - 8..entry].copy_from_slice(&0u64.to_be_bytes());
                    raw.truncate(entry);
                }
                6 => raw[entry + 49..entry + 57].copy_from_slice(&i64::MAX.to_be_bytes()),
                7 => {
                    store.db.execute("UPDATE lifecycle_journals SET stage=2 WHERE kind=? AND operation_uuid=?", params![kind,id]).unwrap();
                }
                _ => unreachable!(),
            }
            store.db.execute("UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=31 AND target_identity=?", params![raw,Sha256::digest(&raw).as_slice(),request.operation.as_bytes().as_slice()]).unwrap();
            let before = f.scan();
            assert!(
                store.execute_at(store.token(), &request, date()).is_err(),
                "mode={mode}, fault={fault}"
            );
            assert_eq!(f.scan(), before);
            drop(store);
            assert!(
                Store::open(&mut control, &f.path).is_err(),
                "mode={mode}, fault={fault}"
            );
        }
    }
}

#[test]
fn retired_pin_scope_history_preserves_other_live_pins_across_write_failures() {
    for mode in [0, 1] {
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
            let request = setup_runtime(&mut store, mode, true, false).0;
            let original = local(&store.db, "survivor");
            let saved = history(&store.db);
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
            assert_eq!(local(&store.db, "survivor"), original);
            assert_eq!(history(&store.db), saved);
            let after = f.scan();
            assert_eq!(
                store.execute_at(store.token(), &request, date()).unwrap(),
                result
            );
            assert_eq!(f.scan(), after);
        }
    }
}

#[test]
fn retired_pin_scope_history_recovers_process_exit_before_and_after_commit() {
    for mode in [0, 1] {
        for phase in ["uncommitted", "committed"] {
            let f = Fixture::new();
            let (request, saved) = {
                let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
                let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
                let mut store = Store::open(&mut control, &f.path).unwrap();
                let request = setup_runtime(&mut store, mode, true, false).0;
                (request, history(&store.db))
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
                    .receipt(store.token(), request.operation)
                    .unwrap()
                    .is_some(),
                phase == "committed"
            );
            let result = store.execute_at(store.token(), &request, date()).unwrap();
            assert!(matches!(result, Outcome::Changed(_)));
            assert_eq!(history(&store.db), saved);
            let after = f.scan();
            assert_eq!(
                store.execute_at(store.token(), &request, date()).unwrap(),
                result
            );
            assert_eq!(f.scan(), after);
        }
    }
}

#[test]
fn retired_pin_scope_history_uses_the_original_cutoff_after_later_retirement() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (request, private, _) = setup(&mut store, 0, false);
    let result = store.execute_at(store.token(), &request, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)));
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let choice = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([245; 16]),
        expected_revision: None,
        command: Command::ChangePinScope(phi_core::pins::scope::ChangeScope {
            source: state.actual,
            target: Scope::App,
            generation: state.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    };
    let chosen = store.execute_at(store.token(), &choice, date()).unwrap();
    assert!(matches!(chosen, Outcome::PinScopeRequested { .. }));
    let back = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([246; 16]),
        expected_revision: None,
        command: Command::ApplyPinScope(phi_core::pins::scope::ApplyScope {
            transition: choice.operation,
            desired_revision: chosen.revision(),
        }),
    };
    let returned = store.execute_at(store.token(), &back, date()).unwrap();
    assert!(matches!(returned, Outcome::Changed(_)));
    let proof = fresh(&mut store, &private);
    settle_scope_setting(&mut store, &private, &proof, 250);
    land(
        &mut store,
        &private,
        &proof,
        b"later-live",
        &[arrival(1, &pin("later-retired", "", "V", 100))],
    );
    land(
        &mut store,
        &private,
        &proof,
        b"later-death",
        &[deletion_tests::death("later-retired", 2)],
    );
    let deleted: i64 = store
        .db
        .query_row(
            "SELECT deleted_at_ms FROM entity_cursors WHERE kind=4 AND identity=?",
            [key("later-retired")],
            |r| r.get(0),
        )
        .unwrap();
    let h = empty_round(&mut store, &private, &proof);
    assert_eq!(
        store
            .sweep_sync_pin_cursor_retention(store.token(), &h, deleted + RETENTION_MS + 1)
            .unwrap()
            .expired,
        1
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=28",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan();
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        result
    );
    assert_eq!(
        store.execute_at(store.token(), &back, date()).unwrap(),
        returned
    );
    assert_eq!(f.scan(), before);
}

#[test]
fn retired_pin_scope_history_refuses_oversized_original_records_before_decoding() {
    for mode in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let request = ready(&mut store, mode);
        store
            .db
            .execute(
                "UPDATE lifecycle_journals SET evidence=zeroblob(?) WHERE kind=?",
                params![
                    i64::try_from(wire::MAX_MESSAGE_BYTES + 1).unwrap(),
                    if mode < 2 {
                        28
                    } else if mode == 2 {
                        27
                    } else {
                        29
                    }
                ],
            )
            .unwrap();
        let scope = store.inspect_pin_scope(store.token()).unwrap();
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::Rejected {
                reason: Rejection::ScopeApplicationBlocked,
                ..
            }
        ));
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), scope);
    }
}

#[test]
fn retired_pin_scope_history_collision_binds_explicit_choices_from_actual_profile_input() {
    use phi_core::pins::scope::repair::{Action, Choice, Decision};
    for keep in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (forward, private, _) = setup(&mut store, 0, false);
        let forward_result = store.execute_at(store.token(), &forward, date()).unwrap();
        assert!(matches!(forward_result, Outcome::Changed(_)));
        let proof = fresh(&mut store, &private);
        settle_scope_setting(&mut store, &private, &proof, 250);
        let owner = crate::data::pins::wire_owner(
            &store.db,
            &phi_core::pins::Owner::Profile(LocalProfileId::new("Default".into()).unwrap()),
        )
        .unwrap()
        .unwrap();
        let raw = owned("retired", owner);
        let profile_key = phi_core::sync::prepared::EntityKey::from_payload(&raw).unwrap();
        land(
            &mut store,
            &private,
            &proof,
            b"profile-reuses-lineage",
            &[arrival(1, &raw)],
        );
        let original: String = store
            .db
            .query_row(
                "SELECT local_claim FROM entity_cursors WHERE kind=4 AND identity=?",
                [&profile_key.identity],
                |r| r.get(0),
            )
            .unwrap();
        let saved = history(&store.db);
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        let choice = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([245; 16]),
            expected_revision: None,
            command: Command::ChangePinScope(phi_core::pins::scope::ChangeScope {
                source: state.actual,
                target: Scope::App,
                generation: state.generation,
                preferred_profile: None,
                preferred_space: None,
            }),
        };
        let requested = store.execute_at(store.token(), &choice, date()).unwrap();
        assert!(matches!(requested, Outcome::PinScopeRequested { .. }));
        let case = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .expect("a retired App tuple requires a new choice");
        assert_eq!(case.contributions.len(), 1);
        let request = Request {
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
        let decision = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(matches!(
            decision,
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let apply = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([247; 16]),
            expected_revision: None,
            command: Command::ApplyPinScope(phi_core::pins::scope::ApplyScope {
                transition: choice.operation,
                desired_revision: requested.revision(),
            }),
        };
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
        assert_eq!(history(&store.db), saved);
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT local_claim FROM entity_cursors WHERE kind=4 AND identity=?",
                    [&profile_key.identity],
                    |r| r.get::<_, String>(0)
                )
                .unwrap(),
            original
        );
        let lineages: Vec<Vec<u8>> = store
            .db
            .prepare("SELECT pin_lineage FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(lineages.len(), usize::from(keep));
        let old = Key::new("retired".into(), PinOwner::App).unwrap();
        for lineage in lineages {
            let key = Key::new(
                phi_core::pin_identity::local_lineage_key(std::str::from_utf8(&lineage).unwrap()),
                PinOwner::App,
            )
            .unwrap();
            assert!(!phi_core::pin_identity::conflicts(&old, &key));
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            decision
        );
        assert_eq!(
            store.execute_at(store.token(), &forward, date()).unwrap(),
            forward_result
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn retired_pin_scope_history_allows_closed_runtime_without_metadata_retirement() {
    for (mode, populated) in [(1, false), (1, true), (2, false), (3, false)] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (request, _, _) = setup_runtime(&mut store, mode, populated, false);
        let saved = history(&store.db);
        let raw = raw_history(&store.db);
        let result = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(
            matches!(result, Outcome::Changed(_)),
            "mode={mode}: {result:?}"
        );
        assert_eq!(history(&store.db), saved);
        assert_eq!(raw_history(&store.db), raw);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), before);
    }
}

fn raw_history(db: &Connection) -> Vec<Vec<rusqlite::types::Value>> {
    db.prepare("SELECT * FROM unreadable_arrivals ORDER BY birthday,tag_hash,server_version")
        .unwrap()
        .query_map([], |r| {
            (0..r.as_ref().column_count()).map(|i| r.get(i)).collect()
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[test]
fn retired_pin_scope_history_does_not_consume_unmatched_tombstones() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (request, private, proof) = setup_runtime(&mut store, 1, true, false);
    land(
        &mut store,
        &private,
        &proof,
        b"unknown-death",
        &[deletion_tests::death("unknown", 3)],
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM unmatched_tombstones", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    let raw = raw_history(&store.db);
    let saved = history(&store.db);
    let unmatched = || -> Vec<(String, i64)> {
        f.connection()
            .prepare("SELECT tag_hash,server_version FROM unmatched_tombstones")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let death = unmatched();
    // Owner decision 2026-10-31: a death that is not of a claimed Pin cannot
    // change the conversion's sources, so it no longer blocks Apply. The
    // conversion neither consumes it nor rewrites the retired history.
    let result = store.execute_at(store.token(), &request, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
    assert_eq!(history(&store.db), saved);
    assert_eq!(raw_history(&store.db), raw);
    assert_eq!(unmatched(), death, "the unmatched death is not consumed");
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let snapshot = f.scan();
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        result
    );
    assert_eq!(f.scan(), snapshot);
}
