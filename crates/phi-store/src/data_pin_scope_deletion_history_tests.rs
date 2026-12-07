//! Historical deletion evidence reserves identity after real metadata retirement.
use super::*;

fn remove(store: &mut Store<'_, '_>, source: i64) {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let request = Request {
        operation: OperationId::from_bytes([201; 16]),
        store: store.token.store,
        expected_revision: None,
        command: Command::DeletePin(phi_core::pins::Delete {
            only_this_pane: false,
            id: LocalTabId::new("pin-a".into()).unwrap(),
            owner: owner(source),
            scope_generation: state.generation,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(_)
    ));
}
fn retire(store: &mut Store<'_, '_>) {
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
    assert!(
        store
            .db
            .query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4)",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
}
fn history(db: &Connection) -> Vec<Vec<rusqlite::types::Value>> {
    db.prepare("SELECT * FROM lifecycle_journals WHERE kind=24 ORDER BY operation_uuid")
        .unwrap()
        .query_map([], |r| {
            (0..r.as_ref().column_count()).map(|i| r.get(i)).collect()
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
pub(in crate::data::tests) fn populated_fixture() -> Fixture {
    let f = wire_scope::closed_fixture(1, false);
    copy(
        &f.connection(),
        "pin-survivor",
        "survivor",
        1,
        Some("Default"),
    );
    f
}
pub(in crate::data::tests) fn ready(store: &mut Store<'_, '_>) -> Request {
    remove(store, 1);
    retire(store);
    let (choice, result) = choose(store, Scope::App, 202);
    application(&choice, &result, 204)
}

#[test]
fn deletion_scope_history_collision_requires_a_bound_complete_choice() {
    use phi_core::pins::scope::repair::{Action, Choice, Decision};
    for split in [false, true] {
        for keep in [false, true] {
            let f = wire_scope::closed_fixture(0, split);
            let db = f.connection();
            copy(&db, "profile-a", "Legacy-ǅ", 0, Some("Default"));
            if split {
                copy(&db, "profile-b", "Other-ǅ", 1, Some("Default"));
                db.execute("UPDATE tab_rows SET split_partner=CASE local_id WHEN 'profile-a' THEN 'profile-b' ELSE 'profile-a' END WHERE pin_owner_kind=1", []).unwrap();
            }
            let source_rows: Vec<Vec<rusqlite::types::Value>> = db
                .prepare("SELECT * FROM tab_rows WHERE pin_owner_kind=1 ORDER BY local_id")
                .unwrap()
                .query_map([], |r| {
                    (0..r.as_ref().column_count()).map(|i| r.get(i)).collect()
                })
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            let source_assets: Vec<Vec<rusqlite::types::Value>> = db.prepare("SELECT * FROM tab_assets WHERE tab_id IN ('profile-a','profile-b') ORDER BY tab_id,pane").unwrap().query_map([], |r| (0..r.as_ref().column_count()).map(|i| r.get(i)).collect()).unwrap().collect::<Result<_, _>>().unwrap();
            drop(db);
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            remove(&mut store, 0);
            retire(&mut store);
            let saved = history(&store.db);
            let (choice, result) = choose(&mut store, Scope::Profile, 202);
            let forward = application(&choice, &result, 204);
            let forward_result = store.execute_at(store.token(), &forward, date()).unwrap();
            assert!(
                matches!(forward_result, Outcome::Changed(_)),
                "{forward_result:?}"
            );
            // Synthetic later Profile inputs exercise historical alias conflict.
            // The preceding deletion, retirement and empty conversion are real
            // owner transactions; this is not a remote-arrival acceptance test.
            store
                .commit_lifecycle(|db| {
                    for (table, rows) in
                        [("tab_rows", &source_rows), ("tab_assets", &source_assets)]
                    {
                        for row in rows {
                            let marks = vec!["?"; row.len()].join(",");
                            db.execute(
                                &format!("INSERT INTO {table} VALUES({marks})"),
                                rusqlite::params_from_iter(row),
                            )?;
                        }
                    }
                    Ok(())
                })
                .unwrap();
            let (choice, result) = choose(&mut store, Scope::App, 205);
            let blocked = application(&choice, &result, 206);
            let blocked_result = store.execute_at(store.token(), &blocked, date()).unwrap();
            assert!(
                matches!(
                    blocked_result,
                    Outcome::Rejected {
                        reason: Rejection::ScopeApplicationBlocked,
                        ..
                    }
                ),
                "{blocked_result:?}"
            );
            let case = store
                .capture_pin_scope_repair(store.token())
                .unwrap()
                .expect("deleted identities need explicit choices");
            assert_eq!(case.contributions.len(), if split { 2 } else { 1 });
            let request = Request {
                store: store.token.store,
                operation: OperationId::from_bytes([207; 16]),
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
                        .map(|contribution| {
                            let partner = case
                                .rows
                                .iter()
                                .find(|r| r.row.id == contribution.source)
                                .and_then(|r| r.row.split_partner.as_ref())
                                .and_then(|id| case.contributions.iter().find(|c| &c.source == id))
                                .cloned();
                            Choice {
                                contribution,
                                action: if keep {
                                    Action::KeepNew { partner }
                                } else {
                                    Action::Archive
                                },
                            }
                        })
                        .collect(),
                }),
            };
            let decision = store.execute_at(store.token(), &request, date()).unwrap();
            assert!(
                matches!(decision, Outcome::PinRepairDecisionRecorded { .. }),
                "{decision:?}"
            );
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let apply = application(&choice, &result, 208);
            let done = store.execute_at(store.token(), &apply, date()).unwrap();
            assert!(matches!(done, Outcome::Changed(_)), "{done:?}");
            assert_eq!(history(&store.db), saved);
            let historical =
                crate::data::pins::local_deletion::reservations(&store.db, None).unwrap();
            let current: Vec<(String, Vec<u8>)> = store.db.prepare("SELECT local_id,pin_lineage FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0").unwrap().query_map([], |r| Ok((r.get(0)?,r.get(1)?))).unwrap().collect::<Result<_, _>>().unwrap();
            assert_eq!(
                current.len(),
                if keep { if split { 2 } else { 1 } } else { 0 }
            );
            for (id, lineage) in current {
                let key = phi_core::pin_identity::Key::new(
                    phi_core::pin_identity::local_lineage_key(
                        std::str::from_utf8(&lineage).unwrap(),
                    ),
                    wire::PinOwner::App,
                )
                .unwrap();
                assert!(historical.iter().all(|d| d.local.as_str() != id
                    && !phi_core::pin_identity::conflicts(&d.identity, &key)));
            }
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let before = f.scan();
            assert_eq!(
                store.execute_at(store.token(), &apply, date()).unwrap(),
                done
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
}

#[test]
fn deletion_scope_history_rolls_back_and_recovers_exact_apply_receipts() {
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
        let f = populated_fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let request = ready(&mut store);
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
        let done = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(matches!(done, Outcome::Changed(_)), "{failure:?}: {done:?}");
        assert_eq!(history(&store.db), saved);
        let after = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            done
        );
        assert_eq!(f.scan(), after);
    }
}

#[test]
fn deletion_scope_history_preserves_the_queue_before_and_receipt_after_metadata_retirement() {
    for populated in [false, true] {
        let source = i64::from(populated);
        let f = wire_scope::closed_fixture(source, false);
        if populated {
            copy(
                &f.connection(),
                "pin-survivor",
                "survivor",
                1,
                Some("Default"),
            );
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        remove(&mut store, source);
        let saved = history(&store.db);
        assert_eq!(saved.len(), 1);
        let target = if populated {
            Scope::App
        } else {
            Scope::Profile
        };
        let (choice, result) = choose(&mut store, target, 202);
        let cursors = |db: &Connection| {
            db.prepare("SELECT * FROM entity_cursors WHERE kind=4 ORDER BY identity")
                .unwrap()
                .query_map([], |r| {
                    (0..r.as_ref().column_count())
                        .map(|i| r.get::<_, rusqlite::types::Value>(i))
                        .collect::<Result<Vec<_>, _>>()
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        let queue = cursors(&store.db);
        let request = application(&choice, &result, 204);
        let done = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(
            matches!(done, Outcome::Changed(_)),
            "historical deletion must not permanently hold scope: {done:?}"
        );
        assert_eq!(cursors(&store.db), queue);
        retire(&mut store);
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            done
        );
        assert_eq!(history(&store.db), saved);
        assert_eq!(images(&store).len(), if populated { 2 } else { 0 });
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan().digest();
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            done
        );
        assert_eq!(f.scan().digest(), before);
        assert_eq!(history(&store.db), saved);
    }
}

#[test]
fn deletion_scope_history_rejects_missing_substituted_or_stripped_proof() {
    for fault in 0..7 {
        let f = populated_fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let request = ready(&mut store);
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
        let prefix = b"phi-pin-scope-conversion-v13\0".len();
        assert!(raw.starts_with(b"phi-pin-scope-conversion-v13\0"));
        let inner_len = u64::from_be_bytes(raw[prefix..prefix + 8].try_into().unwrap()) as usize;
        let count = prefix + 8 + inner_len + 8; // Empty stable-repair list.
        assert_eq!(
            u64::from_be_bytes(raw[count..count + 8].try_into().unwrap()),
            1
        );
        let entry = count + 8;
        match fault {
            0 => {
                store
                    .db
                    .execute("DELETE FROM lifecycle_journals WHERE kind=24", [])
                    .unwrap();
            }
            1 => raw[entry + 16] ^= 1,
            2 => raw[entry] ^= 1,
            3 => {
                raw = raw[prefix + 8..prefix + 8 + inner_len].to_vec();
                store.db.execute("UPDATE lifecycle_journals SET format_version=7 WHERE kind=31 AND target_identity=?", [request.operation.as_bytes().as_slice()]).unwrap();
            }
            4 => raw[entry + 48..entry + 56].copy_from_slice(&i64::MAX.to_be_bytes()),
            5 => {
                raw[count..count + 8].copy_from_slice(&0u64.to_be_bytes());
                raw.truncate(entry);
            }
            6 => {
                store
                    .db
                    .execute("UPDATE lifecycle_journals SET stage=2 WHERE kind=24", [])
                    .unwrap();
            }
            _ => unreachable!(),
        }
        store.db.execute("UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=31 AND target_identity=?", params![raw, Sha256::digest(&raw).as_slice(), request.operation.as_bytes().as_slice()]).unwrap();
        let before = f.scan();
        assert!(
            store.execute_at(store.token(), &request, date()).is_err(),
            "{fault}"
        );
        assert_eq!(f.scan(), before);
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{fault}");
    }
}

#[test]
fn deletion_scope_history_does_not_borrow_later_deletions_for_an_old_receipt() {
    let f = populated_fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let request = ready(&mut store);
    let done = store.execute_at(store.token(), &request, date()).unwrap();
    assert!(matches!(done, Outcome::Changed(_)));
    let id: String = store
        .db
        .query_row(
            "SELECT local_id FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let deletion = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([205; 16]),
        expected_revision: None,
        command: Command::DeletePin(phi_core::pins::Delete {
            only_this_pane: false,
            id: LocalTabId::new(id).unwrap(),
            owner: Owner::App,
            scope_generation: state.generation,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &deletion, date()).unwrap(),
        Outcome::Changed(_)
    ));
    assert_eq!(history(&store.db).len(), 2);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan();
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        done
    );
    assert_eq!(f.scan(), before);
}

#[test]
fn deletion_scope_history_recovers_process_exit_before_and_after_commit() {
    for phase in ["uncommitted", "committed"] {
        let f = populated_fixture();
        let (request, saved) = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let request = ready(&mut store);
            (request, history(&store.db))
        };
        let before = f.scan();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "data::tests::sync_tests::pin_tests::publication_tests::repair_page_tests::application_tests::scope_tests::history_tests::closed_repair_scope_crash_child", "--nocapture"])
            .env("PHI_SCOPE_HISTORY_CRASH_DATA", &f.path)
            .env("PHI_SCOPE_HISTORY_CRASH_PHASE", phase)
            .env("PHI_SCOPE_HISTORY_CRASH_DELETION", "1").output().unwrap();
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
        let done = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(matches!(done, Outcome::Changed(_)));
        assert_eq!(history(&store.db), saved);
        let after = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            done
        );
        assert_eq!(f.scan(), after);
    }
}

#[test]
fn deletion_scope_history_refuses_oversized_original_evidence_before_decoding() {
    let f = populated_fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let request = ready(&mut store);
    store
        .db
        .execute(
            "UPDATE lifecycle_journals SET evidence=zeroblob(?) WHERE kind=24",
            [i64::try_from(wire::MAX_MESSAGE_BYTES + 1).unwrap()],
        )
        .unwrap();
    let scope = store.inspect_pin_scope(store.token()).unwrap();
    let images = images(&store);
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Rejected {
            reason: Rejection::ScopeApplicationBlocked,
            ..
        }
    ));
    assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), scope);
    assert_eq!(super::images(&store), images);
}
