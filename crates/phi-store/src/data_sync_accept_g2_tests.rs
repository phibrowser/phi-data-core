//! Independent G2 acceptance probes. Synthetic temporary Stores only.
use super::super::super::orphan_tests::space_scope;
use super::super::super::orphan_tests::{hide, owned, space};
use super::*;
use crate::data::pin_scope::follower::{Progress, Trigger};
use phi_core::pins::scope::repair::{Action, Choice, Decision};

fn decide(
    store: &mut Store<'_, '_>,
    case: &crate::data::pin_scope::RepairInspection,
    op: u8,
    keep: bool,
) -> Outcome {
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([op; 16]),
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
    store.execute_at(store.token(), &request, date()).unwrap()
}

fn with_title(raw: &[u8], title: &str) -> Vec<u8> {
    let mut e = PhiEntity::decode(raw).unwrap();
    let Some(EntityKind::PinTab(p)) = &mut e.kind else {
        panic!()
    };
    p.title = Some(SettingValue::string(title, 500));
    e.encode()
}

fn change(store: &mut Store<'_, '_>, target: Scope, op: u8) -> (Request, Outcome) {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let choice = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([op; 16]),
        expected_revision: None,
        command: Command::ChangePinScope(phi_core::pins::scope::ChangeScope {
            source: state.actual,
            target,
            generation: state.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    };
    let requested = store.execute_at(store.token(), &choice, date()).unwrap();
    assert!(
        matches!(requested, Outcome::PinScopeRequested { .. }),
        "{requested:?}"
    );
    (choice, requested)
}

fn apply_for(store: &Store<'_, '_>, choice: &Request, requested: &Outcome, op: u8) -> Request {
    Request {
        store: store.token.store,
        operation: OperationId::from_bytes([op; 16]),
        expected_revision: None,
        command: Command::ApplyPinScope(phi_core::pins::scope::ApplyScope {
            transition: choice.operation,
            desired_revision: requested.revision(),
        }),
    }
}

fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}

fn cursor_images(db: &Connection) -> Vec<Vec<rusqlite::types::Value>> {
    let mut q = db
        .prepare("SELECT * FROM entity_cursors WHERE kind=4 ORDER BY identity")
        .unwrap();
    let columns = q.column_count();
    q.query_map([], |r| (0..columns).map(|i| r.get(i)).collect())
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// Item 1(ii): a recorded source-bound decision, then a real page delivers newer
/// input for that source while the choice is pending. Under the hold rule
/// (owner decision 2026-10-30) that newer input is held raw. The old decision
/// must not apply.
#[test]
fn accept_g2_stale_source_bound_decision_after_actual_scope_page() {
    for (keep, mode) in [(false, 2u8), (false, 1), (false, 0), (true, 0)] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (forward, private, _) = setup(&mut store, 0, false);
        assert!(matches!(
            store.execute_at(store.token(), &forward, date()).unwrap(),
            Outcome::Changed(_)
        ));
        let proof = fresh(&mut store, &private);
        settle_scope_setting(&mut store, &private, &proof, 250);
        let owner = crate::data::pins::wire_owner(
            &store.db,
            &phi_core::pins::Owner::Profile(LocalProfileId::new("Default".into()).unwrap()),
        )
        .unwrap()
        .unwrap();
        let raw = owned("retired", owner);
        land(
            &mut store,
            &private,
            &proof,
            b"profile-input",
            &[arrival(1, &raw)],
        );
        let (choice, requested) = change(&mut store, Scope::App, 245);
        let mut old_case = None;
        if mode < 2 {
            let old = store
                .capture_pin_scope_repair(store.token())
                .unwrap()
                .unwrap();
            if mode == 0 {
                assert!(matches!(
                    decide(&mut store, &old, 246, keep),
                    Outcome::PinRepairDecisionRecorded { .. }
                ));
            }
            old_case = Some(old.case);
        }
        let pending = store.inspect_pin_scope(store.token()).unwrap();
        land(
            &mut store,
            &private,
            &proof,
            b"source-changes",
            &[arrival(
                2,
                &with_title(&raw, "changed while choice pending"),
            )],
        );
        let landed = count(
            &store.db,
            "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND title='changed while choice pending'",
        );
        eprintln!("keep={keep} landed rows with new title: {landed}");
        let held: Vec<(i64, i64, i64)> = store
            .db
            .prepare("SELECT inferred_kind,reason,disposition FROM unreadable_arrivals")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let cur: (i64, Option<String>) = store.db.query_row("SELECT server_version,title FROM entity_cursors c LEFT JOIN tab_rows t ON t.local_id=c.local_claim WHERE c.kind=4", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        eprintln!("mode={mode} keep={keep} held arrivals {held:?} cursor {cur:?}");
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), pending);
        if let Some(c) = old_case {
            let old_now = store
                .inspect_pin_scope_repair(store.token(), c)
                .unwrap()
                .unwrap();
            eprintln!(
                "mode={mode} old case current after page: {}",
                old_now.current
            );
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let apply = apply_for(&store, &choice, &requested, 247);
        let stale = store.execute_at(store.token(), &apply, date()).unwrap();
        eprintln!("keep={keep} stale apply: {stale:?}");
        assert!(
            matches!(stale, Outcome::Rejected { .. }),
            "mode={mode}: old decision applied on changed source: {stale:?}"
        );
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), pending);
        let proof = fresh(&mut store, &private);
        let mut progress = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        // Give every existing owner a real chance: page replay, round end,
        // explicit capture, and a later follower attempt.
        for step in 1..4u64 {
            if matches!(progress, Progress::RepairRequired { .. }) {
                break;
            }
            let h = super::empty_round(&mut store, &private, &proof);
            store
                .end_sync_round(store.token(), &h, store.sync_session.observed_time())
                .unwrap();
            let captured = store.capture_pin_scope_repair(store.token());
            let repairs = count(&store.db, "SELECT count(*) FROM pin_identity_repairs");
            let held = count(
                &store.db,
                "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=0",
            );
            eprintln!(
                "mode={mode} keep={keep} step {step}: capture={:?} repairs={repairs} held={held} prev={progress:?}",
                captured
                    .as_ref()
                    .map(|c| c.as_ref().map(|c| (c.current, c.decision.is_some())))
            );
            progress = store
                .follow_pin_scope_at(
                    store.token(),
                    step * 400_000,
                    Trigger::ExplicitRetry,
                    Some(date()),
                )
                .unwrap();
        }
        let Progress::RepairRequired { case, .. } = progress else {
            panic!("mode={mode} keep={keep}: fresh decision expected: {progress:?}")
        };
        assert_ne!(Some(case), old_case);
        let fresh_case = store
            .inspect_pin_scope_repair(store.token(), case)
            .unwrap()
            .unwrap();
        assert!(fresh_case.current && fresh_case.decision.is_none());
        assert_eq!(
            fresh_case.inputs.len(),
            1,
            "fresh case binds the held input"
        );
        if let Some(old) = old_case {
            superseded_case_points_at_successor(&mut store, old, case, mode == 0, keep);
        }
        assert!(matches!(
            decide(&mut store, &fresh_case, 248, keep),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let apply2 = apply_for(&store, &choice, &requested, 249);
        let result = store.execute_at(store.token(), &apply2, date()).unwrap();
        assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
        assert!(
            store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .pending
                .is_none()
        );
        held_update_merged(&store);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply2, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), before);
        let proof = fresh(&mut store, &private);
        land(&mut store, &private, &proof, b"after-apply", &[]);
        held_update_merged(&store);
        if let Some(old) = old_case {
            superseded_case_points_at_successor(&mut store, old, case, mode == 0, keep);
        }
        assert_eq!(
            store
                .follow_pin_scope_at(store.token(), 5_000_000, Trigger::Wake, Some(date()))
                .unwrap(),
            Progress::Stable
        );
    }
}

/// The decided repair merges the held v2 update of its own component source
/// before converting (owner decision 2026-10-31): the case evidence binds that
/// version. The arrival is consumed (disposition 10), the claimed cursor moves to
/// v2, and every resulting Pin row, including a kept copy, carries it.
fn held_update_merged(store: &Store<'_, '_>) {
    assert_eq!(
        count(
            &store.db,
            "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND server_version=2 AND reason=3 AND disposition=10"
        ),
        1
    );
    assert_eq!(
        count(
            &store.db,
            "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=0"
        ),
        0
    );
    assert_eq!(
        count(
            &store.db,
            "SELECT count(*) FROM entity_cursors c JOIN tab_rows t ON t.local_id=c.local_claim WHERE c.kind=4 AND c.server_version=2 AND t.title='changed while choice pending'"
        ),
        1
    );
    assert_eq!(
        count(
            &store.db,
            "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND title<>'changed while choice pending'"
        ),
        0
    );
}

/// A superseded scope case can no longer be decided: a new decision is rejected
/// with the successor's ID. A decision recorded before supersession stays
/// immutable evidence and its exact retry returns the original receipt.
fn superseded_case_points_at_successor(
    store: &mut Store<'_, '_>,
    old: OperationId,
    successor: OperationId,
    decided: bool,
    keep: bool,
) {
    let inspected = store
        .inspect_pin_scope_repair(store.token(), old)
        .unwrap()
        .unwrap();
    assert!(!inspected.current);
    assert_eq!(inspected.decision.is_some(), decided);
    let rejected = decide(store, &inspected, 251, !keep);
    assert!(
        matches!(
            rejected,
            Outcome::Rejected {
                reason: Rejection::PinIdentityRepairRequired(next),
                ..
            } if next == successor
        ),
        "{rejected:?}"
    );
    if decided {
        assert!(matches!(
            decide(store, &inspected, 246, keep),
            Outcome::PinRepairDecisionRecorded { case, .. } if case == old
        ));
    }
}

fn held_ledger(db: &Connection) -> Vec<Vec<rusqlite::types::Value>> {
    let mut q = db
        .prepare("SELECT * FROM unreadable_arrivals ORDER BY tag_hash,server_version")
        .unwrap();
    let columns = q.column_count();
    q.query_map([], |r| (0..columns).map(|i| r.get(i)).collect())
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// Item 1(i) under the hold rule (owner decision 2026-10-30): a dead-Space Pin
/// arrival during a pending choice is held raw with no kind-27 discard. The
/// held ledger survives reopen. After the Space lifecycle owner's retention
/// purge, Apply (or, separately, Cancel) ends the hold; the next ordinary page
/// discards it once under the stable-scope policy and a replay never recreates it.
#[test]
fn accept_g2_dead_space_arrival_is_held_until_apply_or_cancel_then_discarded_once() {
    for (target, cancel) in [
        (Scope::App, false),
        (Scope::Profile, false),
        (Scope::App, true),
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        space_scope(&mut store);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"space", true, &[arrival(1, &space())]),
        )
        .unwrap();
        hide(&mut store, &h, &private);
        change(&mut store, target, 240);
        let pending = store.inspect_pin_scope(store.token()).unwrap();
        let cursors = cursor_images(&store.db);
        let raw = owned("owner-gate", PinOwner::Space("dying-space".into()));
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"owner-gate", false, &[arrival(1, &raw)]),
        )
        .unwrap();
        let k27 = "SELECT count(*) FROM lifecycle_journals WHERE kind=27";
        let held = "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0";
        assert_eq!(
            count(&store.db, k27),
            0,
            "{target:?}: discarded while pending"
        );
        assert_eq!(count(&store.db, held), 1);
        assert_eq!(cursor_images(&store.db), cursors);
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), pending);
        let ledger = held_ledger(&store.db);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(held_ledger(&store.db), ledger);
        let proof = fresh(&mut store, &private);
        if cancel {
            let p = pending.as_ref().unwrap().pending.clone().unwrap();
            let request = Request {
                operation: OperationId::from_bytes([247; 16]),
                store: store.token.store,
                expected_revision: None,
                command: Command::CancelPinScope(phi_core::pins::scope::CancelScope {
                    transition: p.operation,
                    desired_revision: p.revision,
                }),
            };
            assert!(matches!(
                store.execute_at(store.token(), &request, date()).unwrap(),
                Outcome::Changed(_)
            ));
        } else {
            let blocked = store
                .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
                .unwrap();
            let Progress::Waiting(w) = &blocked else {
                panic!("{blocked:?}")
            };
            assert!(
                w.dependencies
                    .contains(&crate::data::pin_scope::follower::Dependency::SpaceAvailability)
            );
            // Real owner event: Space retention purge. The held arrival stays raw.
            let h = super::empty_round(&mut store, &private, &proof);
            assert_eq!(
                store
                    .sweep_sync_space_retention(store.token(), &h, 1001 + RETENTION_MS)
                    .unwrap()
                    .purged,
                1
            );
            assert_eq!(count(&store.db, k27), 0);
            assert_eq!(count(&store.db, held), 1);
            // Same pending choice, same monotonic time: a lifecycle commit must
            // cause immediate re-evaluation, not the old backoff timer.
            let progress = store
                .follow_pin_scope_at(store.token(), 1, Trigger::Wake, Some(date()))
                .unwrap();
            assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
        }
        assert!(
            store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .pending
                .is_none()
        );
        // The next ordinary page replays the held ledger under the stable scope.
        land(&mut store, &private, &proof, b"after-hold", &[]);
        assert_eq!(count(&store.db, k27), 1, "{target:?}/{cancel}");
        assert_eq!(count(&store.db, held), 0, "{target:?}/{cancel}");
        assert_eq!(
            count(&store.db, "SELECT count(*) FROM tab_rows WHERE row_kind=3"),
            0
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        land(&mut store, &private, &proof, b"replay", &[arrival(1, &raw)]);
        assert_eq!(count(&store.db, k27), 1);
        assert_eq!(
            count(&store.db, "SELECT count(*) FROM tab_rows WHERE row_kind=3"),
            0
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

/// Item 2 under the hold rule: Pin input arrives while a choice is pending and
/// is held raw, then the conversion Apply fails (rollback or commit-unknown).
/// Reopen shows the unchanged actual scope, the original choice pending, the
/// held ledger intact and no half conversion; Apply then completes and the next
/// page lands the held input under the new stable scope.
#[test]
fn accept_g2_apply_failure_after_held_pending_page_leaves_old_scope_and_held_input() {
    for failure in [
        Failure::PinScope(0),
        Failure::PinScope(2),
        Failure::PinScope(5),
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
            &[arrival(1, &pin("crash", "", "V", 100))],
        );
        claim_tests::settle_empty(&mut store, &h, &private);
        let (choice, requested) = change(&mut store, Scope::Profile, 242);
        let apply = apply_for(&store, &choice, &requested, 244);
        let pending = store.inspect_pin_scope(store.token()).unwrap();
        let cursors = cursor_images(&store.db);
        // Unclaimed target-owned input: held now, admissible after Apply.
        let incoming = with_title(
            &owned(
                "held-before-crash",
                PinOwner::Profile("account-default".into()),
            ),
            "held before crash",
        );
        land(
            &mut store,
            &private,
            &proof,
            b"pending-page",
            &[arrival(1, &incoming)],
        );
        let titled = "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND title='held before crash'";
        let held = "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0";
        assert_eq!(count(&store.db, titled), 0);
        assert_eq!(count(&store.db, held), 1);
        assert_eq!(cursor_images(&store.db), cursors);
        let ledger = held_ledger(&store.db);
        let after_page = f.scan();
        store.failure = Some(failure);
        let r = store.execute_at(store.token(), &apply, date());
        assert!(r.is_err(), "{failure:?}: {r:?}");
        drop(store);
        if failure != Failure::Commit {
            assert_eq!(
                f.scan(),
                after_page,
                "{failure:?} leaked partial conversion"
            );
        }
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if failure == Failure::Commit {
            let replay = store.execute_at(store.token(), &apply, date()).unwrap();
            assert!(matches!(replay, Outcome::Changed(_)), "{replay:?}");
        } else {
            assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), pending);
            assert_eq!(held_ledger(&store.db), ledger);
            assert_eq!(cursor_images(&store.db), cursors);
            let proof = fresh(&mut store, &private);
            let h = begin(&mut store, &private, &proof);
            finish(&mut store, &h, &private, &page(b"empty", false, &[])).unwrap();
            // Still pending: the replayed page holds again.
            assert_eq!(count(&store.db, held), 1);
            assert_eq!(count(&store.db, titled), 0);
            let prep = store
                .prepare_sync_next(
                    store.token(),
                    &h,
                    OperationId::from_bytes([215; 16]),
                    &private,
                )
                .unwrap();
            assert!(
                !matches!(prep, Preparation::Ready(_)),
                "{failure:?}: publication against old scope sample"
            );
            let done = store.execute_at(store.token(), &apply, date()).unwrap();
            assert!(matches!(done, Outcome::Changed(_)), "{done:?}");
        }
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!(state.actual, Scope::Profile);
        assert!(state.pending.is_none());
        let proof = fresh(&mut store, &private);
        land(&mut store, &private, &proof, b"after-apply", &[]);
        assert_eq!(count(&store.db, held), 0, "{failure:?}");
        assert_eq!(count(&store.db, titled), 1, "{failure:?}");
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

/// Coordinator item 1: substituted or corrupt pending decision evidence grants
/// no Pin page admission; the arrival changes no Pin cursor.
#[test]
fn accept_g2_substituted_pending_decision_grants_no_page_fence() {
    for mode in 0..3 {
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
            &[arrival(1, &pin("subst", "", "V", 100))],
        );
        claim_tests::settle_empty(&mut store, &h, &private);
        let other = OperationId::from_bytes([77; 16]);
        let edit = Request {
            store: store.token.store,
            operation: other,
            expected_revision: None,
            command: Command::EditPin(phi_core::pins::Edit {
                id: LocalTabId::new(local(&store.db, "subst")).unwrap(),
                owner: phi_core::pins::Owner::App,
                scope_generation: phi_core::ids::Generation::new(0).unwrap(),
                title: Some("x".into()),
                url: None,
            }),
        };
        let _ = store.execute_at(store.token(), &edit, date()).unwrap();
        change(&mut store, Scope::Profile, 242);
        store
            .commit_lifecycle(|db| {
                match mode {
                    0 => db.execute(
                        "UPDATE data_settings SET pending_scope_operation=?",
                        [vec![9u8; 16]],
                    )?,
                    1 => db.execute(
                        "UPDATE data_settings SET pending_scope_operation=?",
                        [other.as_bytes().to_vec()],
                    )?,
                    _ => db.execute(
                        "UPDATE data_settings SET desired_revision=desired_revision-1",
                        [],
                    )?,
                };
                Ok(())
            })
            .unwrap();
        let cursors = cursor_images(&store.db);
        let h = begin(&mut store, &private, &proof);
        let r = finish(
            &mut store,
            &h,
            &private,
            &page(b"subst", false, &[arrival(2, &pin("subst", "", "W", 200))]),
        );
        eprintln!("mode {mode}: page {r:?}");
        assert_eq!(cursor_images(&store.db), cursors, "mode {mode}");
    }
}

/// G2-F1 through the production path only: the follower itself captures the
/// scope case, then newer input arrives (held raw under the hold rule), then
/// explicit retries.
#[test]
fn accept_g2_follower_captured_case_then_newer_input_requires_fresh_decision() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (forward, private, _) = setup(&mut store, 0, false);
    assert!(matches!(
        store.execute_at(store.token(), &forward, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let proof = fresh(&mut store, &private);
    settle_scope_setting(&mut store, &private, &proof, 250);
    let owner = crate::data::pins::wire_owner(
        &store.db,
        &phi_core::pins::Owner::Profile(LocalProfileId::new("Default".into()).unwrap()),
    )
    .unwrap()
    .unwrap();
    let raw = owned("retired", owner);
    land(
        &mut store,
        &private,
        &proof,
        b"profile-input",
        &[arrival(1, &raw)],
    );
    change(&mut store, Scope::App, 245);
    let k35 = "SELECT count(*) FROM lifecycle_journals WHERE kind=35";
    assert_eq!(count(&store.db, k35), 0);
    let first = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    eprintln!(
        "F1-prod follow#0 Wake t=0: {first:?} kind35={}",
        count(&store.db, k35)
    );
    let Progress::RepairRequired { case: old, .. } = first else {
        panic!("follower should capture the case: {first:?}")
    };
    land(
        &mut store,
        &private,
        &proof,
        b"source-changes",
        &[arrival(
            2,
            &with_title(&raw, "changed while choice pending"),
        )],
    );
    let cursor = "SELECT server_version FROM entity_cursors WHERE kind=4";
    eprintln!(
        "F1-prod after v2 page: cursor_version={} held_pin={}",
        count(&store.db, cursor),
        count(
            &store.db,
            "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=0"
        )
    );
    let mut last = None;
    for (i, now) in [1u64, 400_000, 800_000, 1_200_000].into_iter().enumerate() {
        let progress = store
            .follow_pin_scope_at(store.token(), now, Trigger::ExplicitRetry, Some(date()))
            .unwrap();
        let summary = match &progress {
            Progress::Waiting(w) => format!(
                "Waiting{{failure:{:?}, attempts:{}, retry_at_ms:{}, observed_revision:{}, dependencies:{:?}}}",
                w.failure,
                w.attempts,
                w.retry_at_ms,
                w.observed_revision.get(),
                w.dependencies
            ),
            other => format!("{other:?}"),
        };
        eprintln!(
            "F1-prod follow#{} ExplicitRetry t={now}: {summary} kind35={} cursor_version={}",
            i + 1,
            count(&store.db, k35),
            count(&store.db, cursor)
        );
        if matches!(
            progress,
            Progress::RepairRequired { .. } | Progress::Applied { .. }
        ) {
            last = Some(progress);
            break;
        }
        let h = super::empty_round(&mut store, &private, &proof);
        store
            .end_sync_round(store.token(), &h, store.sync_session.observed_time())
            .unwrap();
    }
    let Some(Progress::RepairRequired { case, .. }) = last else {
        panic!("G2-F1: no fresh decision was ever requested")
    };
    assert_ne!(case, old);
    // One fresh record, linked to the old one, in the same follower pass.
    assert_eq!(count(&store.db, k35), 2);
    let fresh_case = store
        .inspect_pin_scope_repair(store.token(), case)
        .unwrap()
        .unwrap();
    assert!(fresh_case.current && fresh_case.decision.is_none());
    superseded_case_points_at_successor(&mut store, old, case, false, false);
    assert!(matches!(
        decide(&mut store, &fresh_case, 248, false),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let applied = store
        .follow_pin_scope_at(
            store.token(),
            2_000_000,
            Trigger::ExplicitRetry,
            Some(date()),
        )
        .unwrap();
    assert!(matches!(applied, Progress::Applied { .. }), "{applied:?}");
    held_update_merged(&store);
    let scan = f.scan();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(f.scan(), scan);
    assert_eq!(
        store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap(),
        Progress::Stable
    );
    superseded_case_points_at_successor(&mut store, old, case, false, false);
}

/// Fresh capture with supersession is one transaction: a fault at the journal
/// or sequence write leaves the previous image, commit-unknown fences, and the
/// next mount captures (or finds) exactly one successor.
#[test]
fn accept_g2_fresh_scope_case_capture_failures_leave_the_previous_image() {
    for failure in [
        Failure::PinScopeRepairJournal,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (forward, private, _) = setup(&mut store, 0, false);
        assert!(matches!(
            store.execute_at(store.token(), &forward, date()).unwrap(),
            Outcome::Changed(_)
        ));
        let proof = fresh(&mut store, &private);
        settle_scope_setting(&mut store, &private, &proof, 250);
        let owner = crate::data::pins::wire_owner(
            &store.db,
            &phi_core::pins::Owner::Profile(LocalProfileId::new("Default".into()).unwrap()),
        )
        .unwrap()
        .unwrap();
        let raw = owned("retired", owner);
        land(
            &mut store,
            &private,
            &proof,
            b"profile-input",
            &[arrival(1, &raw)],
        );
        change(&mut store, Scope::App, 245);
        let Progress::RepairRequired { case: old, .. } = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap()
        else {
            panic!("{failure:?}: first case")
        };
        land(
            &mut store,
            &private,
            &proof,
            b"source-changes",
            &[arrival(
                2,
                &with_title(&raw, "changed while choice pending"),
            )],
        );
        let before = f.scan();
        store.failure = Some(failure);
        let result = store.capture_pin_scope_repair(store.token());
        assert!(result.is_err(), "{failure:?}: {result:?}");
        drop(store);
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before, "{failure:?}: partial supersession");
        }
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let k35 = "SELECT count(*) FROM lifecycle_journals WHERE kind=35";
        assert_eq!(
            count(&store.db, k35),
            if failure == Failure::Commit { 2 } else { 1 },
            "{failure:?}"
        );
        let Progress::RepairRequired { case, .. } = store
            .follow_pin_scope_at(store.token(), 0, Trigger::ExplicitRetry, Some(date()))
            .unwrap()
        else {
            panic!("{failure:?}: fresh case after reopen")
        };
        assert_ne!(case, old);
        assert_eq!(
            count(&store.db, k35),
            2,
            "{failure:?}: exactly one successor"
        );
        superseded_case_points_at_successor(&mut store, old, case, false, false);
        let scan = f.scan();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(f.scan(), scan);
        let again = store
            .follow_pin_scope_at(store.token(), 0, Trigger::ExplicitRetry, Some(date()))
            .unwrap();
        assert!(matches!(again, Progress::RepairRequired { case: c, .. } if c == case));
        assert_eq!(f.scan(), scan, "{failure:?}: repeated capture is stable");
        // The decided Apply that merges the case-bound held update is atomic too.
        let fresh_case = store
            .inspect_pin_scope_repair(store.token(), case)
            .unwrap()
            .unwrap();
        assert!(matches!(
            decide(&mut store, &fresh_case, 248, failure == Failure::Sequence),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let decided = f.scan();
        let pending = store.inspect_pin_scope(store.token()).unwrap();
        let apply_failure = match failure {
            Failure::PinScopeRepairJournal => Failure::PinScope(0),
            Failure::Sequence => Failure::PinScope(5),
            _ => Failure::Commit,
        };
        store.failure = Some(apply_failure);
        let r = store.follow_pin_scope_at(store.token(), 0, Trigger::ExplicitRetry, Some(date()));
        assert!(
            !matches!(r, Ok(Progress::Applied { .. })),
            "{apply_failure:?}: {r:?}"
        );
        drop(store);
        if apply_failure != Failure::Commit {
            assert_eq!(f.scan(), decided, "{apply_failure:?}: partial merge");
        }
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if apply_failure != Failure::Commit {
            assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), pending);
            let applied = store
                .follow_pin_scope_at(store.token(), 0, Trigger::ExplicitRetry, Some(date()))
                .unwrap();
            assert!(matches!(applied, Progress::Applied { .. }), "{applied:?}");
        }
        held_update_merged(&store);
        let merged = f.scan();
        drop(store);
        // Mount recomputes the merged conversion from the recorded source image
        // and the bound kind-34 proof.
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(f.scan(), merged, "{apply_failure:?}: reopen is stable");
        held_update_merged(&store);
    }
}

/// G1-F1 rule (c), owner decision 2026-10-31: a published App Pin `é` converts
/// to Profile while the other device's converted copy arrives with the same-owner
/// canonical spelling `e\u{301}`. With a single candidate there is no choice to
/// make: the follower applies without a case, the converted row keeps `é` and is
/// claimed by the exact incoming tuple, and the kind-31 v20 provenance names
/// rule 3. Reopen and exact Apply retry are identical.
#[test]
fn accept_g1_f1_single_candidate_canonical_alias_associates_without_prompt() {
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
        &[arrival(1, &pin("\u{e9}", "", "V", 100))],
    );
    claim_tests::settle_empty(&mut store, &h, &private);
    let (choice, requested) = change(&mut store, Scope::Profile, 242);
    let incoming = owned("e\u{301}", PinOwner::Profile("account-default".into()));
    land(
        &mut store,
        &private,
        &proof,
        b"alias-page",
        &[arrival(1, &incoming)],
    );
    assert_eq!(
        count(
            &store.db,
            "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0"
        ),
        1
    );
    let progress = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
    assert_eq!(
        count(
            &store.db,
            "SELECT count(*) FROM lifecycle_journals WHERE kind=35"
        ),
        0,
        "no prompt"
    );
    let key = Key::new(
        "e\u{301}".into(),
        PinOwner::Profile("account-default".into()),
    )
    .unwrap();
    let (row, server): (String, Vec<u8>) = store
        .db
        .query_row(
            "SELECT local_claim,server_payload FROM entity_cursors WHERE kind=4 AND identity=?",
            [key.encode()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(server, incoming, "exact incoming bytes");
    let (lineage, owner_kind): (Vec<u8>, i64) = store
        .db
        .query_row(
            "SELECT pin_lineage,pin_owner_kind FROM tab_rows WHERE local_id=?",
            [&row],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(lineage, "\u{e9}".as_bytes(), "local spelling kept");
    assert_eq!(owner_kind, 1);
    assert_eq!(
        count(
            &store.db,
            "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=0"
        ),
        0
    );
    let (format, evidence): (i64, Vec<u8>) = store
        .db
        .query_row(
            "SELECT format_version,evidence FROM lifecycle_journals WHERE kind=31 ORDER BY expected_revision DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(format, 20);
    assert_eq!(evidence[evidence.len() - 9], 3, "rule (c) provenance");
    let apply = apply_for(&store, &choice, &requested, 243);
    let scan = f.scan();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(f.scan(), scan, "mount recomputes the association");
    let replay = store.execute_at(store.token(), &apply, date()).unwrap();
    // A different Apply operation for the finished choice is stale and writes nothing.
    assert!(
        matches!(
            replay,
            Outcome::Rejected {
                reason: Rejection::StaleScope,
                ..
            }
        ),
        "{replay:?}"
    );
    assert_eq!(
        store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap(),
        Progress::Stable
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

/// Mount recomputes the merged decided conversion from the recorded source
/// image and the bound kind-34 proof (owner decision 2026-10-31): altering the
/// merged converted image recorded in the kind-31 history (with a valid
/// checksum), or the consumed kind-34 record, refuses mount with `InvalidData`
/// and writes nothing.
#[test]
fn accept_g2_decided_merge_refuses_tampered_row_or_consumed_proof_at_mount() {
    for tamper in [
        "merged-image",
        "UPDATE lifecycle_journals SET evidence=x'00' WHERE kind=34 AND expected_revision=(SELECT max(expected_revision) FROM lifecycle_journals WHERE kind=34)",
        "DELETE FROM lifecycle_journals WHERE kind=34 AND expected_revision=(SELECT max(expected_revision) FROM lifecycle_journals WHERE kind=34)",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (forward, private, _) = setup(&mut store, 0, false);
        assert!(matches!(
            store.execute_at(store.token(), &forward, date()).unwrap(),
            Outcome::Changed(_)
        ));
        let proof = fresh(&mut store, &private);
        settle_scope_setting(&mut store, &private, &proof, 250);
        let owner = crate::data::pins::wire_owner(
            &store.db,
            &phi_core::pins::Owner::Profile(LocalProfileId::new("Default".into()).unwrap()),
        )
        .unwrap()
        .unwrap();
        let raw = owned("retired", owner);
        land(
            &mut store,
            &private,
            &proof,
            b"profile-input",
            &[arrival(1, &raw)],
        );
        change(&mut store, Scope::App, 245);
        land(
            &mut store,
            &private,
            &proof,
            b"source-changes",
            &[arrival(
                2,
                &with_title(&raw, "changed while choice pending"),
            )],
        );
        let Progress::RepairRequired { case, .. } = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap()
        else {
            panic!("case")
        };
        let inspected = store
            .inspect_pin_scope_repair(store.token(), case)
            .unwrap()
            .unwrap();
        assert!(matches!(
            decide(&mut store, &inspected, 248, false),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let applied = store
            .follow_pin_scope_at(store.token(), 1, Trigger::ExplicitRetry, Some(date()))
            .unwrap();
        assert!(matches!(applied, Progress::Applied { .. }), "{applied:?}");
        held_update_merged(&store);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
        let db = f.connection();
        if tamper == "merged-image" {
            let (op, mut raw): (Vec<u8>, Vec<u8>) = db
                .query_row(
                    "SELECT operation_uuid,evidence FROM lifecycle_journals WHERE kind=31 ORDER BY expected_revision DESC LIMIT 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            let needle = b"changed while choice pending";
            let last = raw
                .windows(needle.len())
                .rposition(|w| w == needle)
                .expect("merged title in the recorded after image");
            raw[last..last + 7].copy_from_slice(b"CHANGED");
            let digest: [u8; 32] = Sha256::digest(&raw).into();
            db.execute(
                "UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=31 AND operation_uuid=?",
                params![raw, digest.as_slice(), op],
            )
            .unwrap();
        } else {
            assert_eq!(db.execute(tamper, []).unwrap(), 1, "{tamper}");
        }
        // The history owner itself refuses the evidence (mount runs it inside
        // its validation transaction), not merely the file checkpoint.
        let validated = crate::data::validate_local_subset(&db).map(|_| ());
        assert!(
            matches!(validated, Err(Error::InvalidData)),
            "{tamper}: {validated:?}"
        );
        drop(db);
        let before = f.scan();
        // `Store::open` refuses earlier with `RecoveryRequired` because the file
        // checkpoint no longer matches; a refusal either way, and no write.
        let opened = Store::open(&mut control, &f.path).map(|_| ());
        assert!(opened.is_err(), "{tamper}: {opened:?}");
        assert_eq!(f.scan().digest(), before.digest(), "{tamper}: no write");
    }
}

/// Gate overlap (owner decision 2026-10-31): a host captures a current case
/// for a choice the automatic conversion could complete (sole published
/// candidate with a canonical alias). An undecided case does not block the
/// automatic conversion, which closes it (deciding it afterwards is stale). A
/// recorded decision on the current case is honored: Apply attaches the case
/// instead of bypassing it, and keep-new adds its extra copy.
#[test]
fn accept_g1_f1_current_case_is_honored_or_closed_by_the_automatic_conversion() {
    for decided in [false, true] {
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
            &[arrival(1, &pin("\u{e9}", "", "V", 100))],
        );
        claim_tests::settle_empty(&mut store, &h, &private);
        change(&mut store, Scope::Profile, 242);
        let incoming = owned("e\u{301}", PinOwner::Profile("account-default".into()));
        land(
            &mut store,
            &private,
            &proof,
            b"alias-page",
            &[arrival(1, &incoming)],
        );
        // Kind-35 v5 (2026-11-03): rule (c) admits this alias, so the current
        // policy captures no case at all. A pre-v5 (v4) case is created
        // through the test-only legacy policy; it is honored when decided and
        // closed by the automatic conversion when undecided.
        assert!(
            store
                .capture_pin_scope_repair(store.token())
                .unwrap()
                .is_none(),
            "v5 captures no case when v9 can proceed"
        );
        crate::data::tests::LEGACY_COUPLED_POLICY.with(|p| p.set(true));
        let case = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .expect("a host can capture the legacy v4 alias case");
        crate::data::tests::LEGACY_COUPLED_POLICY.with(|p| p.set(false));
        assert!(case.current && case.decision.is_none());
        if decided {
            assert!(matches!(
                decide(&mut store, &case, 246, true),
                Outcome::PinRepairDecisionRecorded { .. }
            ));
        }
        let progress = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        assert!(
            matches!(progress, Progress::Applied { .. }),
            "decided={decided}: {progress:?}"
        );
        let key = Key::new(
            "e\u{301}".into(),
            PinOwner::Profile("account-default".into()),
        )
        .unwrap();
        let row: String = store
            .db
            .query_row(
                "SELECT local_claim FROM entity_cursors WHERE kind=4 AND identity=?",
                [key.encode()],
                |r| r.get(0),
            )
            .unwrap();
        let lineage: Vec<u8> = store
            .db
            .query_row(
                "SELECT pin_lineage FROM tab_rows WHERE local_id=?",
                [&row],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(lineage, "\u{e9}".as_bytes());
        let profile_rows = count(
            &store.db,
            "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1",
        );
        let format: i64 = store
            .db
            .query_row(
                "SELECT format_version FROM lifecycle_journals WHERE kind=31 ORDER BY expected_revision DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        if decided {
            assert_eq!(profile_rows, 2, "keep-new adds its extra copy");
            assert_ne!(format, 20, "the attached case, not rule (c)");
        } else {
            assert_eq!(profile_rows, 1);
            assert_eq!(format, 20, "automatic rule (c)");
            let stale = decide(&mut store, &case, 247, false);
            assert!(
                matches!(
                    stale,
                    Outcome::Rejected {
                        reason: Rejection::StaleRepairEvidence,
                        ..
                    }
                ),
                "{stale:?}"
            );
        }
        let scan = f.scan();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(f.scan(), scan, "decided={decided}: reopen is stable");
        assert_eq!(
            store
                .follow_pin_scope_at(store.token(), 1, Trigger::Wake, Some(date()))
                .unwrap(),
            Progress::Stable
        );
    }
}
