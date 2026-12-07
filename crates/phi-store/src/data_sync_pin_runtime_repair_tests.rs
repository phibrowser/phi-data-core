//! Real pages must retain established peer authority inside a repair component.
use super::*;

#[test]
fn physical_scope_repair_preserves_established_peer_checks_during_a_later_transition() {
    for input in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (peer, _, record, _) = staged(&mut store, &private, &proof);
        store
            .execute_at(store.token(), &decision(&record, true), date())
            .unwrap();
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(3, &scope_tests::setting("profile", 2_000_000_000))],
        );
        let scope = store.inspect_pin_scope(store.token()).unwrap();
        if input > 0 {
            let next = if input == 1 {
                arrival(1, &pin("established", "", "V", 3_000_000_000))
            } else {
                deletion_tests::death("established", 2)
            };
            drain(&mut store, &private, &proof, &[next]);
        }
        let before = store
            .inspect_pin_repair(store.token(), record.case())
            .unwrap();
        let clock = store.control.state().unwrap().high_water;
        let result = store
            .execute_at(store.token(), &application(&record), date())
            .unwrap();
        if input == 0 {
            assert!(
                matches!(result, Outcome::PinRepairResolved { .. }),
                "{result:?}"
            );
            assert_eq!(local(&store.db, "established"), peer.as_str());
        } else {
            assert!(
                matches!(
                    result,
                    Outcome::Rejected {
                        reason: Rejection::RepairApplicationBlocked,
                        ..
                    }
                ),
                "{result:?}"
            );
            assert_eq!(
                store
                    .inspect_pin_repair(store.token(), record.case())
                    .unwrap(),
                before
            );
            assert_eq!(store.control.state().unwrap().high_water, clock);
        }
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), scope);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn pin_cursor_dependency_waits_for_an_actual_uncertain_request_to_settle() {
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
        &[arrival(1, &pin("established", "", "V", 300))],
    );
    claim_tests::settle_empty(&mut store, &h, &private);
    edit(&mut store, "established", 205);
    let h = drain(&mut store, &private, &proof, &[]);
    let (_, original_request) = issue(&mut store, &h, &private, 210);
    let (peer, rows, key) = local_pair(&mut store);
    let actual = arrival(1, &pin(key.lineage(), "established", "W", 1_000_000_000));
    // Lose the in-flight transport response; recovery must reuse its exact
    // persisted request before a cursor-backed repair can be admitted.
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    drain(&mut store, &private, &proof, &[actual]);
    assert!(
        crate::pin_repairs::pending_in_view(&store.db)
            .unwrap()
            .is_empty()
    );
    assert_eq!(local(&store.db, "established"), peer.as_str());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof, &[]);
    let (attempt, retried) = issue(&mut store, &h, &private, 215);
    assert_eq!(
        retried.artifact.record().exact_request,
        original_request.artifact.record().exact_request
    );
    assert_eq!(
        retried.artifact.record().context.batch,
        original_request.artifact.record().context.batch
    );
    complete(&mut store, attempt, &retried, 2, 1).unwrap();
    drain(&mut store, &private, &proof, &[]);
    let cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
    assert_eq!(cases.len(), 1);
    let record = &cases[0].record;
    let captured = record
        .evidence()
        .iter()
        .find(|e| e.kind == crate::pin_repairs::EvidenceKind::Cursor)
        .unwrap();
    assert_eq!(
        crate::pin_repairs::cursor::decode_bound(record, captured)
            .unwrap()
            .version
            .get(),
        2
    );
    assert!(matches!(
        store
            .execute_at(store.token(), &decision(record, false), date())
            .unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    assert!(matches!(
        store
            .execute_at(store.token(), &application(record), date())
            .unwrap(),
        Outcome::PinRepairResolved { .. }
    ));
    assert_eq!(local(&store.db, "established"), peer.as_str());
    assert_eq!(local(&store.db, key.lineage()), rows[0].as_str());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn contradictory_or_dead_cursor_peer_input_cannot_be_ignored_by_an_old_repair_choice() {
    for death in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (peer, _, record, _) = staged(&mut store, &private, &proof);
        store
            .execute_at(store.token(), &decision(&record, false), date())
            .unwrap();
        let input = if death {
            deletion_tests::death("established", 2)
        } else {
            arrival(1, &pin("established", "", "V", 2_000_000_000))
        };
        drain(&mut store, &private, &proof, &[input]);
        let retained = store
            .inspect_pin_repair(store.token(), record.case())
            .unwrap();
        let clock = store.control.state().unwrap().high_water;
        assert!(
            matches!(
                store
                    .execute_at(store.token(), &application(&record), date())
                    .unwrap(),
                Outcome::Rejected {
                    reason: Rejection::RepairApplicationBlocked,
                    ..
                }
            ),
            "death={death}"
        );
        assert_eq!(store.control.state().unwrap().high_water, clock);
        assert_eq!(
            store
                .inspect_pin_repair(store.token(), record.case())
                .unwrap(),
            retained
        );
        assert_eq!(local(&store.db, "established"), peer.as_str());
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn live_cursor_repair_application_rolls_back_or_recovers_without_reassigning_peer_history() {
    for failure in [
        Some(Failure::PinCursor(0)),
        Some(Failure::PinArrival(0)),
        Some(Failure::Row),
        Some(Failure::Sequence),
        Some(Failure::Receipt),
        Some(Failure::Commit),
        None,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (peer, _, record, _) = staged(&mut store, &private, &proof);
        store
            .execute_at(store.token(), &decision(&record, true), date())
            .unwrap();
        let before = f.scan();
        let request = application(&record);
        store.failure = failure;
        let result = store.execute_at(store.token(), &request, date());
        assert_eq!(
            result.is_err(),
            failure.is_some(),
            "{failure:?}: {result:?}"
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if failure.is_some() && failure != Some(Failure::Commit) {
            assert_eq!(f.scan(), before);
        }
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::PinRepairResolved { .. }
        ));
        assert_eq!(local(&store.db, "established"), peer.as_str());
        let saved = store
            .inspect_pin_repair(store.token(), record.case())
            .unwrap()
            .unwrap();
        assert_eq!(saved.record, record);
        assert!(saved.resolved.is_some());
        let after = f.scan();
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::PinRepairResolved { .. }
        ));
        assert_eq!(f.scan(), after);
    }
}

#[test]
fn cursor_dependency_codec_and_current_binding_reject_truncation_mutation_and_drift() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (peer, _, record, _) = staged(&mut store, &private, &proof);
    let original = record
        .evidence()
        .iter()
        .find(|e| e.kind == crate::pin_repairs::EvidenceKind::Cursor)
        .unwrap();
    for end in 0..original.bytes.len() {
        assert!(crate::pin_repairs::cursor::decode(&original.bytes[..end]).is_err());
    }
    let mut trailing = original.bytes.clone();
    trailing.push(0);
    assert!(crate::pin_repairs::cursor::decode(&trailing).is_err());
    let mut wrong = original.clone();
    wrong.key = Key::new("another".into(), PinOwner::App).unwrap().encode();
    assert!(crate::pin_repairs::cursor::decode_bound(&record, &wrong).is_err());
    assert!(crate::pin_repairs::cursor::current_matches(&store.db, &record, original).unwrap());
    for sql in [
        "UPDATE entity_cursors SET server_version=server_version+1 WHERE kind=4",
        "UPDATE entity_cursors SET server_provenance=CASE WHEN server_provenance=3 THEN 1 ELSE 3 END WHERE kind=4",
        "UPDATE sync_state SET enrollment_epoch=enrollment_epoch+1",
        "UPDATE sync_state SET birthday='different-birthday'",
    ] {
        store.db.execute_batch("SAVEPOINT cursor_drift").unwrap();
        store.db.execute(sql, []).unwrap();
        assert!(
            !crate::pin_repairs::cursor::current_matches(&store.db, &record, original).unwrap(),
            "{sql}"
        );
        store
            .db
            .execute_batch("ROLLBACK TO cursor_drift; RELEASE cursor_drift")
            .unwrap();
    }
    assert_eq!(local(&store.db, "established"), peer.as_str());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn newer_arrival_for_a_retained_cursor_peer_requires_a_fresh_complete_decision() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (peer, rows, original, _) = staged(&mut store, &private, &proof);
    let choice = decision(&original, true);
    let receipt = store.execute_at(store.token(), &choice, date()).unwrap();
    let key = identity(&store, &rows[0]);
    let newer = arrival(2, &pin("established", key.lineage(), "V", 2_000_000_000));
    drain(&mut store, &private, &proof, std::slice::from_ref(&newer));
    let cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
    assert_eq!(
        cases.len(),
        2,
        "new input for a retained cursor peer changes the complete case evidence"
    );
    let next = cases
        .iter()
        .find(|c| c.is_pending())
        .unwrap()
        .record
        .clone();
    assert_ne!(next.case(), original.case());
    let old = cases
        .iter()
        .find(|c| c.record.case() == original.case())
        .unwrap();
    assert_eq!(old.superseded.as_ref().unwrap().successor, next.case());
    assert_eq!(old.record, original);
    assert!(old.resolved.is_none());
    assert!(
        next.evidence()
            .iter()
            .any(|e| e.kind == crate::pin_repairs::EvidenceKind::Cursor)
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    drain(&mut store, &private, &proof, &[newer]);
    assert_eq!(
        crate::pin_repairs::pending_in_view(&store.db)
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        store.execute_at(store.token(), &choice, date()).unwrap(),
        receipt
    );
    let mut choice = decision(&next, true);
    choice.operation = OperationId::from_bytes([242; 16]);
    assert!(matches!(
        store.execute_at(store.token(), &choice, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let mut request = application(&next);
    request.operation = OperationId::from_bytes([243; 16]);
    let Command::ApplyPinRepair(apply) = &mut request.command else {
        unreachable!()
    };
    apply.decision = choice.operation;
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::PinRepairResolved { .. }
    ));
    assert_eq!(local(&store.db, "established"), peer.as_str());
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT server_version FROM entity_cursors WHERE kind=4 AND local_claim=?",
                [peer.as_str()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

fn local_pair(store: &mut Store<'_, '_>) -> (LocalTabId, Vec<LocalTabId>, Key) {
    let peer = LocalTabId::new(local(&store.db, "established")).unwrap();
    let rows = claim_tests::create(store, 2, false, 230);
    let split = Request {
        store: store.token().store,
        operation: OperationId::from_bytes([231; 16]),
        expected_revision: None,
        command: Command::SetPinSplit(phi_core::pins::SetPinSplit {
            panes: Vec::new(),
            id: rows[0].clone(),
            owner: phi_core::pins::Owner::App,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            partner: Some(peer.clone()),
            layout: phi_core::bookmarks::editing::Patch::Set("horizontal".into()),
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &split, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let key = identity(store, &rows[0]);
    (peer, rows, key)
}

fn staged(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> (
    LocalTabId,
    Vec<LocalTabId>,
    crate::pin_repairs::Record,
    sync::Handle,
) {
    app_scope(store);
    let h = drain(
        store,
        private,
        proof,
        &[arrival(1, &pin("established", "", "V", 300))],
    );
    claim_tests::settle_empty(store, &h, private);
    let (peer, rows, key) = local_pair(store);
    let h = drain(
        store,
        private,
        proof,
        &[arrival(
            1,
            &pin(key.lineage(), "established", "W", 1_000_000_000),
        )],
    );
    let cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
    assert_eq!(
        cases.len(),
        1,
        "the established peer belongs in a typed complete repair case"
    );
    let record = cases[0].record.clone();
    assert_eq!(record.component().sources.len(), 2);
    assert_eq!(
        record
            .evidence()
            .iter()
            .filter(|e| e.kind == crate::pin_repairs::EvidenceKind::Cursor)
            .count(),
        1
    );
    (peer, rows, record, h)
}

#[test]
fn pin_repair_with_an_established_split_peer_retains_its_cursor_and_allows_unrelated_work() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (peer, rows, record, h) = staged(&mut store, &private, &proof);
    let (a, j) = issue(&mut store, &h, &private, 210);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(
        j.artifact.record().entries[0]
            .snapshot
            .local_claim
            .as_deref(),
        Some(rows[1].as_str())
    );
    complete(&mut store, a, &j, 1, 1).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(matches!(
        store
            .execute_at(store.token(), &decision(&record, true), date())
            .unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let request = application(&record);
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    assert!(
        matches!(outcome, Outcome::PinRepairResolved { .. }),
        "{outcome:?}"
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(local(&store.db, "established"), peer.as_str());
    let partner: String = store
        .db
        .query_row(
            "SELECT split_partner FROM tab_rows WHERE local_id=?",
            [peer.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(partner, rows[0].as_str());
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        outcome
    );
    assert_eq!(
        store
            .inspect_pin_repair(store.token(), record.case())
            .unwrap()
            .unwrap()
            .record,
        record
    );
}
