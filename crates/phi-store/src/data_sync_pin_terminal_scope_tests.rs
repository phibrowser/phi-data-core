//! Whole-scope preservation of unexpired terminal identity obligations.
use super::*;

#[test]
fn terminal_scope_preserves_other_live_pins_across_write_failures() {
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
            let request = terminal_pending(&mut store, mode == 1, true).0;
            let original = local(&store.db, "survivor");
            let saved = terminal_row(&store.db);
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
            assert_eq!(terminal_row(&store.db), saved);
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
fn terminal_scope_recovers_process_exit_before_and_after_commit() {
    for mode in [0, 1] {
        for phase in ["uncommitted", "committed"] {
            let f = Fixture::new();
            let (request, saved) = {
                let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
                let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
                let mut store = Store::open(&mut control, &f.path).unwrap();
                let request = terminal_pending(&mut store, mode == 1, true).0;
                (request, terminal_row(&store.db))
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
            assert_eq!(terminal_row(&store.db), saved);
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
fn terminal_scope_collision_has_a_resumable_explicit_choice() {
    use phi_core::pins::scope::repair::{Action, Choice, Decision};
    for (keep, retire, queued) in [
        (false, false, 0),
        (true, false, 0),
        (false, true, 0),
        (true, true, 0),
        (false, false, 1),
        (true, false, 1),
        (false, false, 2),
        (true, false, 2),
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (forward, private, _) = if queued == 1 {
            pending_delete_tests::pending_empty(&mut store)
        } else if queued == 2 {
            pending_delete_tests::pending(&mut store, 1, true)
        } else {
            terminal_pending(&mut store, true, false)
        };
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
        let raw = owned("terminal-scope", owner);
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
        if retire {
            // Retire metadata directly, without fabricating cursor expiry.
            retire_metadata(&mut store);
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
        }
        let saved = terminal_row(&store.db);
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
            .expect("a retained terminal App tuple requires a new choice");
        // The populated schedule also has a converted local copy whose target
        // placement changed when the new remote row landed. Its retained App
        // backup is a separate contribution, not a proven automatic match.
        let contributions = 1 + usize::from(queued == 2);
        assert_eq!(case.contributions.len(), contributions);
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
        assert_eq!(terminal_row(&store.db), saved);
        if !retire {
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
        }
        let lineages: Vec<Vec<u8>> = store
            .db
            .prepare("SELECT pin_lineage FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            lineages.len(),
            usize::from(keep) * contributions + usize::from(queued == 2)
        );
        let old = Key::new("terminal-scope".into(), PinOwner::App).unwrap();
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
fn terminal_scope_history_survives_actual_expiry_and_metadata_retirement() {
    for remote in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (request, private, proof) = terminal_pending(&mut store, remote, false);
        let result = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(matches!(result, Outcome::Changed(_)));
        let original: Vec<u8> = store
            .db
            .query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=31 AND target_identity=?",
                [request.operation.as_bytes().as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        settle_scope_setting(&mut store, &private, &proof, 250);
        let deleted: i64 = store
            .db
            .query_row(
                "SELECT deleted_at_ms FROM entity_cursors WHERE kind=4 AND identity=?",
                [key("terminal-scope")],
                |r| r.get(0),
            )
            .unwrap();
        let h = empty_round(&mut store, &private, &proof);
        assert_eq!(
            store
                .sweep_sync_pin_cursor_retention(store.token(), &h, deleted + RETENTION_MS - 1)
                .unwrap()
                .expired,
            0
        );
        let h = empty_round(&mut store, &private, &proof);
        assert_eq!(
            store
                .sweep_sync_pin_cursor_retention(store.token(), &h, deleted + RETENTION_MS + 1)
                .unwrap()
                .expired,
            1
        );
        assert!(terminal_row(&store.db).is_empty());
        retire_metadata(&mut store);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT evidence FROM lifecycle_journals WHERE kind=31 AND target_identity=?",
                    [request.operation.as_bytes().as_slice()],
                    |r| r.get::<_, Vec<u8>>(0)
                )
                .unwrap(),
            original
        );
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn terminal_scope_history_rejects_missing_and_substituted_originals() {
    for remote in [false, true] {
        for fault in 0..8 {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (request, _, _) = terminal_pending(&mut store, remote, true);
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
            let prefix = b"phi-pin-scope-conversion-v18\0";
            assert!(raw.starts_with(prefix));
            let mut at = prefix.len();
            let inner = count_at(&raw, &mut at);
            at += inner;
            assert_eq!(count_at(&raw, &mut at), 1);
            let count = at - 8;
            let length = count_at(&raw, &mut at);
            let original = at;
            assert_eq!(raw.len(), original + length);
            let terminal = b"phi-pin-retained-terminal-v1\0";
            assert!(raw[original..].starts_with(terminal));
            at += terminal.len();
            let store_id = at;
            at += 16;
            let birthday_length = count_at(&raw, &mut at);
            let birthday = at;
            at += birthday_length;
            let epoch = at;
            let view = at + 8;
            let version = at + 24;
            match fault {
                0 => raw[store_id] ^= 1,
                1 => raw[birthday] ^= 1,
                2 => raw[epoch..epoch + 8].copy_from_slice(&i64::MAX.to_be_bytes()),
                3 => raw[view..view + 8].copy_from_slice(&i64::MAX.to_be_bytes()),
                4 => raw[version..version + 8].copy_from_slice(&3i64.to_be_bytes()),
                5 => {
                    raw[count..count + 8].copy_from_slice(&0u64.to_be_bytes());
                    raw.truncate(count + 8);
                }
                6 => raw.truncate(raw.len() - 1),
                7 if remote => {
                    assert_eq!(
                        store
                            .db
                            .execute(
                                "DELETE FROM unreadable_arrivals WHERE tag_hash=? AND reason=5",
                                [phi_core::merge::client_tag_hash(
                                    &Key::decode(&key("terminal-scope")).unwrap().client_tag()
                                )],
                            )
                            .unwrap(),
                        1
                    );
                }
                7 => {
                    store
                        .db
                        .execute("DELETE FROM lifecycle_journals WHERE kind=24", [])
                        .unwrap();
                }
                _ => unreachable!(),
            }
            store.db.execute("UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=31 AND target_identity=?", params![raw, Sha256::digest(&raw).as_slice(), request.operation.as_bytes().as_slice()]).unwrap();
            let before = f.scan();
            assert!(
                store.execute_at(store.token(), &request, date()).is_err(),
                "remote={remote}, fault={fault}"
            );
            assert_eq!(f.scan(), before);
            drop(store);
            assert!(
                Store::open(&mut control, &f.path).is_err(),
                "remote={remote}, fault={fault}"
            );
        }
    }
}

#[test]
fn terminal_scope_admission_preserves_each_lifecycle_cause() {
    for mode in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        if mode == 2 {
            space_scope(&mut store);
            let h = drain(&mut store, &private, &proof, &[arrival(1, &space())]);
            claim_tests::settle_empty(&mut store, &h, &private);
            let h = begin(&mut store, &private, &proof);
            hide(&mut store, &h, &private);
            land(
                &mut store,
                &private,
                &proof,
                b"terminal-dead-owner",
                &[arrival(
                    1,
                    &owned("terminal-scope", PinOwner::Space("dying-space".into())),
                )],
            );
        } else {
            app_scope(&mut store);
            let inputs = if mode == 0 {
                vec![]
            } else {
                vec![arrival(1, &pin("terminal-scope", "", "V", 100))]
            };
            let h = drain(&mut store, &private, &proof, &inputs);
            claim_tests::settle_empty(&mut store, &h, &private);
            let local_id = if mode == 0 {
                claim_tests::create(&mut store, 2, true, 230).remove(0)
            } else {
                if mode == 1 {
                    edit(&mut store, "terminal-scope", 230);
                    let h = empty_round(&mut store, &private, &proof);
                    let (a, j) = issue(&mut store, &h, &private, 210);
                    complete(&mut store, a, &j, 1, 4).unwrap();
                }
                LocalTabId::new(local(&store.db, "terminal-scope")).unwrap()
            };
            let remove = Request {
                store: store.token.store,
                operation: OperationId::from_bytes([231; 16]),
                expected_revision: None,
                command: Command::DeletePin(phi_core::pins::Delete {
                    only_this_pane: false,
                    id: local_id,
                    owner: phi_core::pins::Owner::App,
                    scope_generation: phi_core::ids::Generation::new(0).unwrap(),
                }),
            };
            assert!(matches!(
                store.execute_at(store.token(), &remove, date()).unwrap(),
                Outcome::Changed(_)
            ));
            if mode == 1 {
                let h = empty_round(&mut store, &private, &proof);
                claim_tests::settle_empty(&mut store, &h, &private);
            } else if mode == 3 {
                for n in 0..3 {
                    let h = empty_round(&mut store, &private, &proof);
                    let (a, j) = issue(&mut store, &h, &private, 150 + n * 5);
                    complete(&mut store, a, &j, 1, 4).unwrap();
                }
            }
        }
        let snapshot = |db: &Connection| {
            let mut q = db
                .prepare("SELECT * FROM entity_cursors WHERE kind=4 ORDER BY identity")
                .unwrap();
            let columns = q.column_count();
            q.query_map([], |r| {
                (0..columns)
                    .map(|i| r.get::<_, rusqlite::types::Value>(i))
                    .collect::<Result<Vec<_>, _>>()
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
        };
        let before = snapshot(&store.db);
        let rejections = |db: &Connection| {
            let mut q = db
                .prepare("SELECT * FROM live_rejections WHERE kind=4 ORDER BY identity")
                .unwrap();
            let columns = q.column_count();
            q.query_map([], |r| {
                (0..columns)
                    .map(|i| r.get::<_, rusqlite::types::Value>(i))
                    .collect::<Result<Vec<_>, _>>()
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
        };
        let before_rejections = rejections(&store.db);
        if mode == 1 {
            assert_eq!(before_rejections.len(), 1);
        }
        assert_eq!(before.len(), if mode == 0 { 2 } else { 1 });
        let identity: Vec<u8> = store
            .db
            .query_row(
                "SELECT identity FROM entity_cursors WHERE kind=4",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            crate::data::pins::expiry::terminal::capture(
                &store.db,
                &Key::decode(&identity).unwrap()
            )
            .unwrap()
            .is_some(),
            "mode={mode}, row={before:?}"
        );
        let request = terminal_scope_request(
            &mut store,
            if mode == 2 {
                Scope::App
            } else {
                Scope::Profile
            },
        );
        let result = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(
            matches!(result, Outcome::Changed(_))
                || (mode == 2
                    && matches!(
                        result,
                        Outcome::Rejected {
                            reason: crate::data::Rejection::ScopeApplicationBlocked,
                            ..
                        }
                    )),
            "mode={mode}: {result:?}"
        );
        assert_eq!(snapshot(&store.db), before);
        assert_eq!(rejections(&store.db), before_rejections);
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

#[test]
fn terminal_scope_history_reserves_new_allocations_but_allows_real_remote_revival() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (forward, private, proof) = terminal_pending(&mut store, true, false);
    let forward_result = store.execute_at(store.token(), &forward, date()).unwrap();
    assert!(matches!(forward_result, Outcome::Changed(_)));
    settle_scope_setting(&mut store, &private, &proof, 250);
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let change = Request {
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
    let requested = store.execute_at(store.token(), &change, date()).unwrap();
    let back = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([247; 16]),
        expected_revision: None,
        command: Command::ApplyPinScope(phi_core::pins::scope::ApplyScope {
            transition: change.operation,
            desired_revision: requested.revision(),
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &back, date()).unwrap(),
        Outcome::Changed(_)
    ));
    settle_scope_setting(&mut store, &private, &proof, 253);
    let identity = Key::decode(&key("terminal-scope")).unwrap();
    assert!(
        crate::data::pins::choice_reservations::capture(&store.db)
            .unwrap()
            .blocks(
                &LocalTabId::new("unrelated-new-row".into()).unwrap(),
                &identity
            )
    );
    land(
        &mut store,
        &private,
        &proof,
        b"real-revival",
        &[arrival(3, &pin("terminal-scope", "", "V", 300))],
    );
    let revived = LocalTabId::new(local(&store.db, "terminal-scope")).unwrap();
    let index = crate::data::pins::choice_reservations::capture(&store.db).unwrap();
    assert!(!index.blocks(&revived, &identity));
    assert!(index.blocks(
        &LocalTabId::new("unrelated-new-row".into()).unwrap(),
        &identity
    ));
    let edit = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([233; 16]),
        expected_revision: None,
        command: Command::EditPin(phi_core::pins::Edit {
            id: revived,
            owner: phi_core::pins::Owner::App,
            scope_generation: store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .generation,
            title: Some("Accepted edit after revival".into()),
            url: None,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &edit, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let h = empty_round(&mut store, &private, &proof);
    let (attempt, journal) = issue(&mut store, &h, &private, 215);
    assert_eq!(
        journal.artifact.record().entries[0].snapshot.key.identity,
        key("terminal-scope")
    );
    complete(&mut store, attempt, &journal, 4, 1).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan();
    assert_eq!(
        store.execute_at(store.token(), &forward, date()).unwrap(),
        forward_result
    );
    assert_eq!(f.scan(), before);
}
