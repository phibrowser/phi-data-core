//! Rejected live work retains its original policy and row through scope changes.
use super::super::retired_scope_tests::empty_round;
use super::initial::{cursor_images, scope_request, source_images};
use super::*;

#[test]
fn retained_live_scope_preserves_rejected_update_without_clearing_its_gate() {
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
        &[arrival(1, &pin("live-scope", "", "V", 100))],
    );
    claim_tests::settle_empty(&mut store, &h, &private);
    let id = LocalTabId::new(local(&store.db, "live-scope")).unwrap();
    edit(&mut store, "live-scope", 205);
    let h = empty_round(&mut store, &private, &proof);
    let (attempt, original) = issue(&mut store, &h, &private, 210);
    complete(&mut store, attempt, &original, 1, 4).unwrap();
    let key = Key::decode(&key("live-scope")).unwrap();
    let rejection = crate::data::sync::capture_rejection(
        &store.db,
        &original.artifact.record().entries[0].snapshot.key,
    )
    .unwrap();
    assert!(rejection.is_some());
    let apply = scope_request(&mut store, phi_core::pins::Scope::Profile, 242);
    assert!(
        crate::data::pins::retained::capture(&store.db, &key)
            .unwrap()
            .is_some(),
        "retained original"
    );
    let cursors = cursor_images(&store.db);
    let rows = source_images(&store.db, std::slice::from_ref(&id));
    let result = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
    assert_eq!(cursor_images(&store.db), cursors);
    assert_eq!(source_images(&store.db, std::slice::from_ref(&id)), rows);
    assert_eq!(
        crate::data::sync::capture_rejection(
            &store.db,
            &original.artifact.record().entries[0].snapshot.key
        )
        .unwrap(),
        rejection
    );
    assert!(store.db.query_row("SELECT server_id IS NULL AND server_version=0 AND server_payload IS NULL AND reconciled_payload IS NOT NULL FROM entity_cursors WHERE kind=4 AND identity=?",[key.encode()],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        result
    );
    assert_eq!(f.scan(), before);
}

#[derive(Clone, Copy, Debug)]
enum State {
    Rejected(u8),
    Conflict(bool),
    Rebaselined,
    Yielded(Option<u64>),
    Initial(u64),
}

fn pending_live(
    store: &mut Store<'_, '_>,
    state: State,
) -> (DevicePrivateKey, DeviceAuthorization, LocalTabId, Key) {
    let (private, proof) = paired(store);
    app_scope(store);
    let initial = matches!(state, State::Initial(_));
    let h = drain(
        store,
        &private,
        &proof,
        &if initial {
            vec![]
        } else {
            vec![arrival(1, &pin("retained-live", "", "V", 100))]
        },
    );
    claim_tests::settle_empty(store, &h, &private);
    let id = if initial {
        claim_tests::create(store, 1, false, 230).remove(0)
    } else {
        LocalTabId::new(local(&store.db, "retained-live")).unwrap()
    };
    let lineage: String = store
        .db
        .query_row(
            "SELECT CAST(pin_lineage AS TEXT) FROM tab_rows WHERE local_id=?",
            [id.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    if !initial {
        edit(store, &lineage, 205);
    }
    if matches!(state, State::Yielded(_)) {
        let h = begin(store, &private, &proof);
        finish(
            store,
            &h,
            &private,
            &page(
                b"retained-death",
                false,
                &[deletion_tests::death(&lineage, 2)],
            ),
        )
        .unwrap();
    }
    let key = Key::new(lineage, phi_core::wire::PinOwner::App).unwrap();
    let (code, count) = match state {
        State::Rejected(n) => (4, n),
        State::Rebaselined => (4, 1),
        State::Conflict(_) => (2, 1),
        State::Yielded(code) => (code.unwrap_or(4), u8::from(code.is_some())),
        State::Initial(code) => (code, 1),
    };
    for i in 0..count {
        let h = empty_round(store, &private, &proof);
        let (attempt, j) = issue(store, &h, &private, 210 + i);
        complete(store, attempt, &j, 3, code).unwrap();
        if matches!(state, State::Conflict(true)) {
            finish(store, &h, &private, &page(b"conflict-empty", false, &[])).unwrap();
        }
    }
    if matches!(state, State::Rebaselined) {
        let h = begin(store, &private, &proof);
        finish(
            store,
            &h,
            &private,
            &page(
                b"rebaseline-retained",
                false,
                &[arrival(4, &pin("retained-live", "", "V", 100))],
            ),
        )
        .unwrap();
    }
    (private, proof, id, key)
}

#[test]
fn retained_live_scope_lifecycle_matrix_returns_to_the_original_publication_owner() {
    use super::super::retired_scope_tests::settle_scope_setting;
    use phi_core::pins::scope::repair::{Action, Choice, Decision};
    for state in [
        State::Rejected(1),
        State::Rejected(2),
        State::Rejected(3),
        State::Rejected(4),
        State::Conflict(false),
        State::Conflict(true),
        State::Rebaselined,
        State::Yielded(None),
        State::Yielded(Some(4)),
        State::Yielded(Some(2)),
        State::Initial(4),
        State::Initial(2),
    ] {
        eprintln!("lifecycle {state:?}");
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _proof, id, key) = pending_live(&mut store, state);
        let forward = scope_request(&mut store, phi_core::pins::Scope::Profile, 242);
        let cursors = cursor_images(&store.db);
        let rows = source_images(&store.db, std::slice::from_ref(&id));
        let entity_key = phi_core::sync::prepared::EntityKey {
            kind: Kind::Pin,
            identity: key.encode(),
        };
        let rejection = crate::data::sync::capture_rejection(&store.db, &entity_key).unwrap();
        let forward_result = store.execute_at(store.token(), &forward, date()).unwrap();
        assert!(
            matches!(forward_result, Outcome::Changed(_)),
            "{state:?}: {forward_result:?}"
        );
        assert_eq!(cursor_images(&store.db), cursors);
        assert_eq!(source_images(&store.db, std::slice::from_ref(&id)), rows);
        assert_eq!(
            crate::data::sync::capture_rejection(&store.db, &entity_key).unwrap(),
            rejection
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        settle_scope_setting(&mut store, &private, &proof, 250);
        let h = empty_round(&mut store, &private, &proof);
        let (a, j) = issue(&mut store, &h, &private, 220);
        assert!(
            j.artifact
                .record()
                .entries
                .iter()
                .all(|e| e.snapshot.key != entity_key)
        );
        complete(&mut store, a, &j, 1, 1).unwrap();
        let back = scope_request(&mut store, phi_core::pins::Scope::App, 245);
        let case = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .expect("original physical identity remains reserved");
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
                        action: Action::Archive,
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
        let proof = fresh(&mut store, &private);
        let back_result = store.execute_at(store.token(), &back, date()).unwrap();
        assert!(
            matches!(back_result, Outcome::Changed(_)),
            "{state:?}: {back_result:?}"
        );
        assert_eq!(source_images(&store.db, std::slice::from_ref(&id)), rows);
        // A new authored edit, followed by the normal drained pull, is the
        // policy event that resets a bounded rejection gate. Conversion isn't.
        let edit = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([206; 16]),
            expected_revision: None,
            command: Command::EditPin(phi_core::pins::Edit {
                id: id.clone(),
                owner: phi_core::pins::Owner::App,
                scope_generation: phi_core::ids::Generation::new(2).unwrap(),
                title: Some("new intent after return".into()),
                url: None,
            }),
        };
        assert!(matches!(
            store.execute_at(store.token(), &edit, date()).unwrap(),
            Outcome::Changed(_)
        ));
        settle_scope_setting(&mut store, &private, &proof, 251);
        let mut h = empty_round(&mut store, &private, &proof);
        if matches!(state, State::Yielded(Some(_))) {
            assert!(matches!(
                store
                    .prepare_sync_next(
                        store.token(),
                        &h,
                        OperationId::from_bytes([224; 16]),
                        &private
                    )
                    .unwrap(),
                Preparation::NoChange
            ));
            h = begin(&mut store, &private, &proof);
            finish(
                &mut store,
                &h,
                &private,
                &page(
                    b"actual-revival-base",
                    false,
                    &[arrival(4, &pin("retained-live", "", "W", 150))],
                ),
            )
            .unwrap();
        }
        let (a, j) = issue(&mut store, &h, &private, 225);
        let sent = j
            .artifact
            .record()
            .entries
            .iter()
            .find(|e| e.snapshot.key == entity_key)
            .expect("original identity publishes again");
        assert_eq!(sent.snapshot.local_claim.as_deref(), Some(id.as_str()));
        assert_eq!(sent.snapshot.scope_generation, Some(2));
        complete(&mut store, a, &j, 5, 1).unwrap();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &forward, date()).unwrap(),
            forward_result
        );
        assert_eq!(
            store.execute_at(store.token(), &back, date()).unwrap(),
            back_result
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn retained_live_scope_preserves_originals_across_writer_faults() {
    for failure in [
        Failure::PinScope(0),
        Failure::PinScope(2),
        Failure::PinScopeJournal,
        Failure::Receipt,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (_, _, id, _) = pending_live(&mut store, State::Yielded(Some(4)));
        let apply = scope_request(&mut store, phi_core::pins::Scope::Profile, 242);
        let cursors = cursor_images(&store.db);
        let rows = source_images(&store.db, std::slice::from_ref(&id));
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store.execute_at(store.token(), &apply, date()).is_err(),
            "{failure:?}"
        );
        drop(store);
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before);
        }
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(result, Outcome::Changed(_)));
        assert_eq!(cursor_images(&store.db), cursors);
        assert_eq!(source_images(&store.db, std::slice::from_ref(&id)), rows);
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn retained_live_scope_refuses_lost_or_substituted_original_authority() {
    for corrupt in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        pending_live(&mut store, State::Yielded(Some(4)));
        let apply = scope_request(&mut store, phi_core::pins::Scope::Profile, 242);
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        if corrupt == 3 {
            store
                .db
                .execute("DELETE FROM unreadable_arrivals WHERE reason=5", [])
                .unwrap();
        } else {
            let sql = match corrupt {
                0 => "UPDATE prepared_batches SET response=NULL WHERE batch_uuid=?",
                1 => "UPDATE prepared_batches SET request_digest=zeroblob(32) WHERE batch_uuid=?",
                _ => "UPDATE prepared_commits SET local_claim='unrelated' WHERE batch_uuid=?",
            };
            store.db.execute(sql, [[210u8; 16].as_slice()]).unwrap();
        }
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
fn retained_live_scope_recovers_actual_process_exits() {
    for phase in ["uncommitted", "committed"] {
        let f = Fixture::new();
        let (apply, cursors) = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            pending_live(&mut store, State::Yielded(Some(4)));
            let apply = scope_request(&mut store, phi_core::pins::Scope::Profile, 242);
            (apply, cursor_images(&store.db))
        };
        let before = f.scan();
        let output=std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","data::tests::sync_tests::pin_tests::publication_tests::repair_page_tests::application_tests::scope_tests::history_tests::closed_repair_scope_crash_child","--nocapture"])
            .env("PHI_SCOPE_HISTORY_CRASH_DATA",&f.path).env("PHI_SCOPE_HISTORY_CRASH_PHASE",phase).output().unwrap();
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
        assert_eq!(cursor_images(&store.db), cursors);
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), before);
    }
}

#[path = "data_sync_pin_live_scope_rg2_tests.rs"]
mod rg2;
