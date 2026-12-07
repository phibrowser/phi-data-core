use super::*;
use phi_core::pins::scope::{CancelScope, ChangeScope};
fn change(operation: u8, target: Scope) -> Request {
    Request {
        operation: OperationId::from_bytes([operation; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command: Command::ChangePinScope(ChangeScope {
            source: Scope::App,
            target,
            generation: Generation::new(4).unwrap(),
            preferred_profile: Some(LocalProfileId::new("Default".into()).unwrap()),
            preferred_space: Some(LocalSpaceId::new("work".into()).unwrap()),
        }),
    }
}
fn cancel(operation: u8, transition: u8, revision: i64) -> Request {
    Request {
        operation: OperationId::from_bytes([operation; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command: Command::CancelPinScope(CancelScope {
            transition: OperationId::from_bytes([transition; 16]),
            desired_revision: StoreRevision::new(revision).unwrap(),
        }),
    }
}
fn physical(db: &Connection) -> Vec<Vec<rusqlite::types::Value>> {
    let mut all = Vec::new();
    for sql in [
        "SELECT * FROM tab_rows ORDER BY local_id",
        "SELECT * FROM tab_assets ORDER BY tab_id,pane",
        "SELECT * FROM entity_cursors ORDER BY kind,identity",
    ] {
        let mut q = db.prepare(sql).unwrap();
        let n = q.column_count();
        all.extend(
            q.query_map([], |r| (0..n).map(|i| r.get(i)).collect())
                .unwrap()
                .collect::<Result<Vec<Vec<_>>, _>>()
                .unwrap(),
        );
    }
    all
}
#[test]
fn scope_choice_is_durable_pending_intent_without_converting_or_republishing_pins() {
    let f = fixture(0);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = physical(&store.db);
    let request = change(91, Scope::Profile);
    let result = store.execute_at(store.token(), &request, date()).unwrap();
    assert!(matches!(&result,Outcome::PinScopeRequested {revision,..} if revision.get()==1));
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert_eq!(state.actual, Scope::App);
    assert_eq!(state.desired, Scope::Profile);
    assert_eq!(state.generation.get(), 4);
    assert_eq!(state.pending.as_ref().unwrap().operation, request.operation);
    assert_eq!(before, physical(&store.db));
    assert!(
        crate::data::pins::publication::context(&store.db)
            .unwrap()
            .is_none()
    );
    assert!(
        crate::data::settings::sync::publication(&store.db)
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        store
            .execute_at(store.token(), &edit(0, 92, Some("blocked"), None), date())
            .unwrap(),
        Outcome::Rejected {
            reason: Rejection::StaleScope,
            ..
        }
    ));
    let high = store.control.state().unwrap().high_water;
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        state,
        store.inspect_pin_scope(store.token()).unwrap().unwrap()
    );
    assert_eq!(
        result,
        store.execute_at(store.token(), &request, date()).unwrap()
    );
    assert_eq!(store.control.state().unwrap().high_water, high);
    assert_eq!(before, physical(&store.db));
}

/// Re-acceptance coverage (owner rule 2026-10-30): while a choice is pending,
/// create, edit and delete Pin commands at the current generation are refused
/// with `StaleScope` and change no Pin row, asset or cursor. An unrelated
/// Bookmark command still commits. After Cancel, Pin commands at the new
/// generation commit again.
#[test]
fn pending_scope_refuses_every_pin_command_while_unrelated_commands_continue() {
    let f = fixture(0);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store
        .execute_at(store.token(), &change(91, Scope::Profile), date())
        .unwrap();
    let pending = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert!(pending.pending.is_some());
    let at = |mut request: Request, generation: Generation| {
        match &mut request.command {
            Command::EditPin(c) => c.scope_generation = generation,
            Command::CreatePins(c) => c.scope_generation = generation,
            Command::DeletePin(c) => c.scope_generation = generation,
            _ => unreachable!(),
        }
        request
    };
    let delete = |operation: u8| {
        let mut request = edit(0, operation, None, None);
        request.command = Command::DeletePin(phi_core::pins::Delete {
            only_this_pane: false,
            id: LocalTabId::new("pin-a".into()).unwrap(),
            owner: owner(0),
            scope_generation: Generation::new(4).unwrap(),
        });
        request
    };
    let pins = physical(&store.db);
    for request in [
        edit(0, 100, Some("blocked"), None),
        create(0, 101, false),
        create(0, 102, true),
        delete(103),
    ] {
        let request = at(request, pending.generation);
        let got = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(
            matches!(
                got,
                Outcome::Rejected {
                    reason: Rejection::StaleScope,
                    ..
                }
            ),
            "{request:?}: {got:?}"
        );
        assert_eq!(physical(&store.db), pins);
    }
    let mut bookmark = request(104, "bookmark during pending scope");
    bookmark.expected_revision = None;
    assert!(matches!(
        store.execute_at(store.token(), &bookmark, date()).unwrap(),
        Outcome::Changed(_)
    ));
    assert_eq!(
        store
            .db
            .query_row("SELECT title FROM tab_rows WHERE local_id='a'", [], |r| {
                r.get::<_, String>(0)
            })
            .unwrap(),
        "bookmark during pending scope"
    );
    assert_eq!(
        store.inspect_pin_scope(store.token()).unwrap().unwrap(),
        pending
    );
    let revision = pending.pending.as_ref().unwrap().revision;
    assert!(matches!(
        store
            .execute_at(store.token(), &cancel(105, 91, revision.get()), date())
            .unwrap(),
        Outcome::Changed(_)
    ));
    let stable = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert!(stable.pending.is_none());
    for request in [
        edit(0, 106, Some("after cancel"), None),
        create(0, 107, false),
    ] {
        let request = at(request, stable.generation);
        let got = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(
            matches!(got, Outcome::Changed(_) | Outcome::Created { .. }),
            "{request:?}: {got:?}"
        );
    }
}

#[test]
fn scope_cancel_is_conditional_and_x_y_x_invalidates_old_generation() {
    let f = fixture(0);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let first = change(91, Scope::Profile);
    let first_result = store.execute_at(store.token(), &first, date()).unwrap();
    let second = change(93, Scope::Space);
    let second_result = store.execute_at(store.token(), &second, date()).unwrap();
    assert_eq!(second_result.revision().get(), 2);
    let before = store.inspect_pin_scope(store.token()).unwrap();
    assert!(matches!(
        store
            .execute_at(store.token(), &cancel(94, 91, 1), date())
            .unwrap(),
        Outcome::Rejected {
            reason: Rejection::StaleRevision,
            ..
        }
    ));
    assert_eq!(before, store.inspect_pin_scope(store.token()).unwrap());
    assert_eq!(
        first_result,
        store.execute_at(store.token(), &first, date()).unwrap()
    );
    let cancellation = cancel(95, 93, 2);
    let result = store
        .execute_at(store.token(), &cancellation, date())
        .unwrap();
    assert!(matches!(result, Outcome::Changed(_)));
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert_eq!(state.actual, Scope::App);
    assert_eq!(state.desired, Scope::App);
    assert_eq!(state.generation.get(), 5);
    assert!(state.pending.is_none());
    assert!(matches!(
        store
            .execute_at(store.token(), &edit(0, 96, Some("stale"), None), date())
            .unwrap(),
        Outcome::Rejected {
            reason: Rejection::StaleScope,
            ..
        }
    ));
    let mut edit = edit(0, 97, Some("current"), None);
    let Command::EditPin(c) = &mut edit.command else {
        unreachable!()
    };
    c.scope_generation = Generation::new(5).unwrap();
    assert!(matches!(
        store.execute_at(store.token(), &edit, date()).unwrap(),
        Outcome::Changed(_)
    ));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        result,
        store
            .execute_at(store.token(), &cancellation, date())
            .unwrap()
    );
    assert_eq!(
        state,
        store.inspect_pin_scope(store.token()).unwrap().unwrap()
    );
}

#[test]
fn scope_choice_and_cancel_recover_all_or_nothing_at_each_command_boundary() {
    for cancellation in [false, true] {
        for failure in [
            Failure::Reservation,
            Failure::Row,
            Failure::Intent,
            Failure::Sequence,
            Failure::Receipt,
            Failure::Commit,
        ] {
            let f = fixture(0);
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let request = if cancellation {
                store
                    .execute_at(store.token(), &change(91, Scope::Profile), date())
                    .unwrap();
                cancel(92, 91, 1)
            } else {
                change(91, Scope::Profile)
            };
            let before = f.scan();
            let before_rows = physical(&store.db);
            store.failure = Some(failure);
            assert!(store.execute_at(store.token(), &request, date()).is_err());
            drop(store);
            if failure != Failure::Commit {
                assert_eq!(f.scan().digest(), before.digest());
            }
            let mut store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(before_rows, physical(&store.db));
            let result = store.execute_at(store.token(), &request, date()).unwrap();
            assert_eq!(result.revision().get(), if cancellation { 2 } else { 1 });
            assert_eq!(
                store
                    .inspect_pin_scope(store.token())
                    .unwrap()
                    .unwrap()
                    .pending
                    .is_none(),
                cancellation
            );
        }
    }
}

#[test]
fn scope_pending_state_requires_original_receipt_and_exact_setting_mirror() {
    for sql in [
        "DELETE FROM command_receipts",
        "UPDATE command_receipts SET result=x'00'",
        "UPDATE command_receipts SET committed_sequence=99",
        "UPDATE data_settings SET desired_revision=0",
        "UPDATE data_settings SET pending_scope_operation=zeroblob(16)",
        "UPDATE data_settings SET scope_generation=5",
        "UPDATE data_settings SET desired_pin_scope=2",
        "DELETE FROM setting_values WHERE key='PhiPinnedTabScope'",
        "UPDATE setting_values SET pending_intent=NULL WHERE key='PhiPinnedTabScope'",
    ] {
        let f = fixture(0);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        store
            .execute_at(store.token(), &change(91, Scope::Profile), date())
            .unwrap();
        drop(store);
        f.connection().execute(sql, []).unwrap();
        let before = f.scan();
        assert!(
            validate_local_subset(&f.connection()).is_err(),
            "domain validation accepted {sql}"
        );
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(f.scan().digest(), before.digest());
    }
}

#[test]
fn scope_noops_preserve_stamps_but_changed_preferences_are_a_new_pending_choice() {
    let f = fixture(0);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let high = store.control.state().unwrap().high_water;
    assert!(matches!(
        store
            .execute_at(store.token(), &change(90, Scope::App), date())
            .unwrap(),
        Outcome::Unchanged(_)
    ));
    assert_eq!(store.control.state().unwrap().high_water, high);
    store
        .execute_at(store.token(), &change(91, Scope::Profile), date())
        .unwrap();
    let high = store.control.state().unwrap().high_water;
    assert!(matches!(
        store
            .execute_at(store.token(), &change(92, Scope::Profile), date())
            .unwrap(),
        Outcome::Unchanged(_)
    ));
    assert_eq!(store.control.state().unwrap().high_water, high);
    let mut changed = change(93, Scope::Profile);
    let Command::ChangePinScope(c) = &mut changed.command else {
        unreachable!()
    };
    c.preferred_space = None;
    assert!(matches!(
        store.execute_at(store.token(), &changed, date()).unwrap(),
        Outcome::PinScopeRequested { .. }
    ));
    assert_eq!(
        store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .pending
            .unwrap()
            .operation,
        changed.operation
    );
}

#[test]
fn scope_receipt_preferences_remain_bound_to_the_original_command_even_after_cancellation() {
    for expected in [false, true] {
        for cancelled in [false, true] {
            let f = fixture(0);
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let mut request = change(91, Scope::Profile);
            request.expected_revision = expected.then(|| StoreRevision::new(0).unwrap());
            let mut outcome = store.execute_at(store.token(), &request, date()).unwrap();
            if cancelled {
                store
                    .execute_at(store.token(), &cancel(92, 91, 1), date())
                    .unwrap();
            }
            drop(store);
            Store::open(&mut control, &f.path).unwrap();
            let Outcome::PinScopeRequested { intent, .. } = &mut outcome else {
                unreachable!()
            };
            intent.preferred_profile = Some(LocalProfileId::new("forged-ordering".into()).unwrap());
            f.connection()
                .execute(
                    "UPDATE command_receipts SET result=? WHERE operation_uuid=?",
                    params![outcome.encode(), request.operation.as_bytes().as_slice()],
                )
                .unwrap();
            let before = f.scan();
            assert!(
                read_receipt(&f.connection(), request.operation).is_err(),
                "typed receipt accepted forged intent independently of the mount digest"
            );
            assert!(
                Store::open(&mut control, &f.path).is_err(),
                "changed receipt intent was accepted: expected={expected} cancelled={cancelled}"
            );
            assert_eq!(before.digest(), f.scan().digest());
        }
    }
}

#[test]
fn actual_scope_conversion_commits_every_direction_and_replays_after_reopening() {
    use phi_core::pins::scope::ApplyScope;
    for source in 0..3 {
        for target in 0..3 {
            if source == target {
                continue;
            }
            let f = fixture(source);
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let mut choice = change(
                91,
                phi_core::pins::scope::scope_from_number(target as u8).unwrap(),
            );
            let Command::ChangePinScope(c) = &mut choice.command else {
                unreachable!()
            };
            c.source = phi_core::pins::scope::scope_from_number(source as u8).unwrap();
            store.execute_at(store.token(), &choice, date()).unwrap();
            let high = store.control.state().unwrap().high_water;
            let apply = Request {
                operation: OperationId::from_bytes([92; 16]),
                store: choice.store,
                expected_revision: None,
                command: Command::ApplyPinScope(ApplyScope {
                    transition: choice.operation,
                    desired_revision: StoreRevision::new(1).unwrap(),
                }),
            };
            let result = store.execute_at(store.token(), &apply, date()).unwrap();
            assert!(
                matches!(result, Outcome::Changed(_)),
                "{source}->{target}: {result:?}"
            );
            let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
            assert_eq!(
                phi_core::pins::scope::scope_number(state.actual),
                target as u8
            );
            assert_eq!(state.actual, state.desired);
            assert_eq!(state.generation.get(), 5);
            assert!(state.pending.is_none());
            assert_eq!(store.control.state().unwrap().high_water, high);
            let n:i64=store.db.query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=? AND pin_dormant=0",[target],|r|r.get(0)).unwrap();
            assert_eq!(n, 1);
            let title:String=store.db.query_row("SELECT title FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=? AND pin_dormant=0",[target],|r|r.get(0)).unwrap();
            assert_eq!(title, "é");
            let after = physical(&store.db);
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(
                store.execute_at(store.token(), &apply, date()).unwrap(),
                result
            );
            assert_eq!(physical(&store.db), after);
            assert_eq!(
                store
                    .execute_at(store.token(), &choice, date())
                    .unwrap()
                    .revision()
                    .get(),
                1
            );
            assert_eq!(
                store.inspect_pin_scope(store.token()).unwrap().unwrap(),
                state
            );
        }
    }
}

#[path = "data_pin_scope_conversion_tests.rs"]
mod conversion;
