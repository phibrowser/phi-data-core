//! Request/policy history retains original deletion identities, never batch keys.
use super::*;

fn deletion_history(
    store: &mut Store<'_, '_>,
    missing: bool,
) -> (DevicePrivateKey, DeviceAuthorization) {
    let (private, proof) = paired(store);
    app_scope(store);
    let h = drain(
        store,
        &private,
        &proof,
        &[arrival(1, &pin("old-deletion", "", "V", 100))],
    );
    if missing {
        edit(store, "old-deletion", 230);
        let (attempt, journal) = issue(store, &h, &private, 210);
        complete(store, attempt, &journal, 1, 4).unwrap();
    }
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([231; 16]),
        expected_revision: None,
        command: Command::DeletePin(phi_core::pins::Delete {
            only_this_pane: false,
            id: LocalTabId::new(local(&store.db, "old-deletion")).unwrap(),
            owner: phi_core::pins::Owner::App,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(_)
    ));
    if missing {
        let h = begin(store, &private, &proof);
        finish(store, &h, &private, &page(b"missing-history", false, &[])).unwrap();
        claim_tests::settle_empty(store, &h, &private);
    } else {
        let (attempt, journal) = issue(store, &h, &private, 210);
        complete(store, attempt, &journal, 2, 1).unwrap();
    }
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=?",
                [if missing { 26 } else { 25 }],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    (private, proof)
}
fn history(db: &Connection) -> Vec<Vec<rusqlite::types::Value>> {
    db.prepare(
        "SELECT * FROM lifecycle_journals WHERE kind IN(24,25,26) ORDER BY kind,operation_uuid",
    )
    .unwrap()
    .query_map([], |r| {
        (0..r.as_ref().column_count()).map(|i| r.get(i)).collect()
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}
fn pending_application(store: &Store<'_, '_>, operation: u8) -> Request {
    let pending = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .pending
        .unwrap();
    Request {
        store: store.token.store,
        operation: OperationId::from_bytes([operation; 16]),
        expected_revision: None,
        command: Command::ApplyPinScope(phi_core::pins::scope::ApplyScope {
            transition: pending.operation,
            desired_revision: pending.revision,
        }),
    }
}

#[test]
fn lifecycle_history_scope_conversion_preserves_request_and_policy_logs_after_retirement() {
    for missing in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        deletion_history(&mut store, missing);
        let saved = history(&store.db);
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        let request = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([242; 16]),
            expected_revision: None,
            command: Command::ChangePinScope(phi_core::pins::scope::ChangeScope {
                source: state.actual,
                target: Scope::Profile,
                generation: state.generation,
                preferred_profile: None,
                preferred_space: None,
            }),
        };
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::PinScopeRequested { .. }
        ));
        // Terminal cursors now carry their exact request/policy obligations
        // through conversion; metadata retirement is not its prerequisite.
        let apply = pending_application(&store, 243);
        let done = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(done, Outcome::Changed(_)));
        let cleanup = OperationId::from_bytes([248; 16]);
        store
            .stage_sync_cleanup(
                store.token(),
                cleanup,
                OperationId::from_bytes([191; 16]),
                crate::data::cleanup::Mode::Reconfigure,
            )
            .unwrap();
        crate::data::tests::cleanup_tests::quiesce(&mut store, cleanup);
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
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            done
        );
        assert_eq!(history(&store.db), saved);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            done
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn lifecycle_history_batch_identity_does_not_block_an_unrelated_explicit_pin_repair() {
    // Keeps the settle pass off: it witnesses history reservations around a host's decision (M4).
    crate::data::tests::keep_pin_repair_cases();
    for missing in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = deletion_history(&mut store, missing);
        let saved = history(&store.db);
        let rows = claim_tests::create(&mut store, 1, false, 232);
        let key = identity(&store, &rows[0]);
        land(
            &mut store,
            &private,
            &proof,
            b"unrelated-history",
            &[arrival(1, &pin(key.lineage(), "", "V", 300))],
        );
        let cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
        assert_eq!(cases.len(), 1);
        let record = &cases[0].record;
        let request = decision(record, true);
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let apply = application(record);
        let done = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(
            matches!(done, Outcome::PinRepairResolved { .. }),
            "missing={missing}: {done:?}"
        );
        assert_eq!(history(&store.db), saved);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            done
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn lifecycle_history_missing_request_capture_cannot_authorize_unrelated_repair() {
    // Keeps the settle pass off: it witnesses history reservations around a host's decision (M4).
    crate::data::tests::keep_pin_repair_cases();
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = deletion_history(&mut store, false);
    let rows = claim_tests::create(&mut store, 1, false, 232);
    let key = identity(&store, &rows[0]);
    land(
        &mut store,
        &private,
        &proof,
        b"missing-capture",
        &[arrival(1, &pin(key.lineage(), "", "V", 300))],
    );
    let cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
    assert_eq!(cases.len(), 1);
    let record = &cases[0].record;
    assert!(matches!(
        store
            .execute_at(store.token(), &decision(record, true), date())
            .unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    store
        .db
        .execute("DELETE FROM lifecycle_journals WHERE kind=25", [])
        .unwrap();
    let before = f.scan();
    let apply = application(record);
    assert!(
        store.execute_at(store.token(), &apply, date()).is_err(),
        "a stored authored request cannot lose its root capture"
    );
    assert_eq!(f.scan(), before);
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_err());
}

#[test]
fn lifecycle_history_scope_admission_revalidates_original_request_and_policy_evidence() {
    for missing in [false, true] {
        for fault in 0..4 {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            deletion_history(&mut store, missing);
            let cleanup = OperationId::from_bytes([248; 16]);
            store
                .stage_sync_cleanup(
                    store.token(),
                    cleanup,
                    OperationId::from_bytes([191; 16]),
                    crate::data::cleanup::Mode::Reconfigure,
                )
                .unwrap();
            crate::data::tests::cleanup_tests::quiesce(&mut store, cleanup);
            store
                .retire_local_sync_metadata(store.token(), cleanup)
                .unwrap();
            let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
            let request = Request {
                store: store.token.store,
                operation: OperationId::from_bytes([242; 16]),
                expected_revision: None,
                command: Command::ChangePinScope(phi_core::pins::scope::ChangeScope {
                    source: state.actual,
                    target: Scope::Profile,
                    generation: state.generation,
                    preferred_profile: None,
                    preferred_space: None,
                }),
            };
            assert!(matches!(
                store.execute_at(store.token(), &request, date()).unwrap(),
                Outcome::PinScopeRequested { .. }
            ));
            let kind = if missing { 26 } else { 25 };
            match fault {
                0 => {
                    store
                        .db
                        .execute("DELETE FROM lifecycle_journals WHERE kind=24", [])
                        .unwrap();
                }
                1 => {
                    store
                        .db
                        .execute(
                            "UPDATE lifecycle_journals SET target_identity=x'0000' WHERE kind=?",
                            [kind],
                        )
                        .unwrap();
                }
                2 => {
                    store
                        .db
                        .execute(
                            "UPDATE lifecycle_journals SET evidence=zeroblob(?) WHERE kind=?",
                            params![i64::try_from(wire::MAX_MESSAGE_BYTES + 1).unwrap(), kind],
                        )
                        .unwrap();
                }
                3 => {
                    let mut raw: Vec<u8> = store
                        .db
                        .query_row(
                            "SELECT evidence FROM lifecycle_journals WHERE kind=?",
                            [kind],
                            |r| r.get(0),
                        )
                        .unwrap();
                    raw[0] ^= 1;
                    store.db.execute("UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=?", params![raw,Sha256::digest(&raw).as_slice(),kind]).unwrap();
                }
                _ => unreachable!(),
            }
            let saved = history(&store.db);
            let scope = store.inspect_pin_scope(store.token()).unwrap();
            let apply = pending_application(&store, 244);
            let result = store.execute_at(store.token(), &apply, date());
            assert!(
                result.is_err()
                    || matches!(
                        result,
                        Ok(Outcome::Rejected {
                            reason: Rejection::ScopeApplicationBlocked,
                            ..
                        })
                    ),
                "missing={missing}, fault={fault}: {result:?}"
            );
            assert_eq!(history(&store.db), saved);
            assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), scope);
            drop(store);
            assert!(
                Store::open(&mut control, &f.path).is_err(),
                "missing={missing}, fault={fault}"
            );
        }
    }
}
