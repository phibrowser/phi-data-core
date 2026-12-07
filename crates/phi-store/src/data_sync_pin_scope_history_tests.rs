//! Closed repair reservation history participates in the whole scope transaction.
use super::*;
#[path = "data_sync_pin_scope_history_choice_tests.rs"]
mod choice_tests;
use phi_core::pins::{
    Owner,
    scope::{ApplyScope, ChangeScope},
};

fn conversion(store: &Store<'_, '_>, operation: u8) -> Request {
    let pending = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .pending
        .unwrap();
    Request {
        store: store.token().store,
        operation: OperationId::from_bytes([operation; 16]),
        expected_revision: None,
        command: Command::ApplyPinScope(ApplyScope {
            transition: pending.operation,
            desired_revision: pending.revision,
        }),
    }
}
fn ready(store: &mut Store<'_, '_>, split: bool) -> (crate::pin_repairs::Record, Request) {
    let (private, proof) = paired(store);
    let (_, record) = stage_for_history(store, &private, &proof, split);
    store
        .execute_at(store.token(), &decision(&record, true), date())
        .unwrap();
    land(
        store,
        &private,
        &proof,
        b"history-choice",
        &[arrival(3, &setting("profile", 2_000_000_000))],
    );
    assert!(matches!(
        store
            .execute_at(store.token(), &application(&record), date())
            .unwrap(),
        Outcome::PinRepairResolved { .. }
    ));
    let request = conversion(store, 244);
    (record, request)
}

#[test]
fn closed_repair_scope_keeps_superseded_and_stable_completion_history_and_later_cases() {
    // Keeps the settle pass off: it witnesses the scope history of host-decided cases (M4).
    crate::data::tests::keep_pin_repair_cases();
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (rows, old) = stage_for_history(&mut store, &private, &proof, false);
    let key = identity(&store, &rows[0]);
    store
        .execute_at(store.token(), &decision(&old, true), date())
        .unwrap();
    land(
        &mut store,
        &private,
        &proof,
        b"history-refresh",
        &[arrival(2, &pin(key.lineage(), "", "W", 1_000_000_001))],
    );
    let record = crate::pin_repairs::pending_in_view(&store.db)
        .unwrap()
        .into_iter()
        .find(|p| p.is_pending())
        .unwrap()
        .record;
    let mut choice = decision(&record, true);
    choice.operation = OperationId::from_bytes([242; 16]);
    store.execute_at(store.token(), &choice, date()).unwrap();
    let mut apply = application(&record);
    apply.operation = OperationId::from_bytes([243; 16]);
    let Command::ApplyPinRepair(command) = &mut apply.command else {
        panic!()
    };
    command.decision = choice.operation;
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::PinRepairResolved { .. }
    ));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT status FROM pin_identity_repairs WHERE operation_uuid=?",
                [record.case().as_bytes().as_slice()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    let saved = crate::pin_repairs::pending_in_view(&store.db).unwrap();
    // The original superseded envelope remains a held input until the normal
    // pull owner compares it with the newly accepted higher server version.
    land(&mut store, &private, &proof, b"history-drain", &[]);
    let choose = Request {
        store: record.store(),
        operation: OperationId::from_bytes([245; 16]),
        expected_revision: None,
        command: Command::ChangePinScope(ChangeScope {
            source: Scope::App,
            target: Scope::Profile,
            generation: record.context().generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &choose, date()).unwrap(),
        Outcome::PinScopeRequested { .. }
    ));
    let convert = conversion(&store, 246);
    for sql in [
        "UPDATE unreadable_arrivals SET disposition=0 WHERE inferred_kind=4 AND disposition=10",
        "UPDATE entity_cursors SET server_id='unrelated-server' WHERE kind=4",
    ] {
        let tx = store.db.unchecked_transaction().unwrap();
        tx.execute(sql, []).unwrap();
        assert!(matches!(
            scope_conversion::source_plan(&tx, &convert).unwrap(),
            Err(Rejection::ScopeApplicationBlocked)
        ));
        tx.rollback().unwrap();
    }
    let result = store.execute_at(store.token(), &convert, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
    assert_eq!(
        crate::pin_repairs::pending_in_view(&store.db).unwrap(),
        saved
    );

    let create = Request {
        store: record.store(),
        operation: OperationId::from_bytes([247; 16]),
        expected_revision: None,
        command: Command::CreatePins(phi_core::pins::Create {
            owner: Owner::Profile(LocalProfileId::new("Default".into()).unwrap()),
            scope_generation: phi_core::ids::Generation::new(1).unwrap(),
            index: None,
            entries: vec![phi_core::pins::NewPin {
                panes: Vec::new(),
                title: "Later source".into(),
                url: phi_core::bookmarks::creation::UrlInput::Serialized(
                    "https://later-history.test/".into(),
                ),
                partner: None,
                layout: None,
            }],
        }),
    };
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &create, date()).unwrap()
    else {
        panic!()
    };
    let key = identity(&store, &ids[0]);
    let mut incoming = PhiEntity::decode(&pin(key.lineage(), "", "X", 3_000_000_000)).unwrap();
    let Some(EntityKind::PinTab(pin)) = &mut incoming.kind else {
        panic!()
    };
    pin.owner = crate::data::pins::wire_owner(
        &store.db,
        &Owner::Profile(LocalProfileId::new("Default".into()).unwrap()),
    )
    .unwrap()
    .unwrap();
    land(
        &mut store,
        &private,
        &proof,
        b"history-later-case",
        &[arrival(1, &incoming.encode())],
    );
    assert!(
        crate::pin_repairs::pending_in_view(&store.db)
            .unwrap()
            .iter()
            .any(|p| p.is_pending())
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan();
    assert_eq!(
        store.execute_at(store.token(), &convert, date()).unwrap(),
        result
    );
    assert_eq!(f.scan(), before);
}

#[test]
fn closed_repair_scope_refuses_missing_rehashed_or_downgraded_history_on_replay() {
    // Keeps the settle pass off: it witnesses the scope history of host-decided cases (M4).
    crate::data::tests::keep_pin_repair_cases();
    for corruption in 0..5 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (record, request) = ready(&mut store, false);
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
        let prefix = b"phi-pin-scope-conversion-v12\0".len();
        let len = u64::from_be_bytes(raw[prefix..prefix + 8].try_into().unwrap()) as usize;
        let entry = prefix + 8 + len + 8;
        match corruption {
            0 => {
                raw[entry + 16] ^= 1;
            }
            1 => {
                raw[entry..entry + 16].copy_from_slice(request.operation.as_bytes());
            }
            2 => {
                raw = raw[prefix + 8..prefix + 8 + len].to_vec();
                store.db.execute("UPDATE lifecycle_journals SET format_version=7 WHERE kind=31 AND target_identity=?", [request.operation.as_bytes().as_slice()]).unwrap();
            }
            3 => {
                store
                    .db
                    .execute(
                        "DELETE FROM pin_identity_repairs WHERE operation_uuid=?",
                        [record.case().as_bytes().as_slice()],
                    )
                    .unwrap();
            }
            4 => {
                raw[entry - 8..entry].copy_from_slice(&0u64.to_be_bytes());
                raw.truncate(entry);
            }
            _ => unreachable!(),
        }
        store.db.execute("UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=31 AND target_identity=?", params![raw, Sha256::digest(&raw).as_slice(), request.operation.as_bytes().as_slice()]).unwrap();
        assert!(
            store.execute_at(store.token(), &request, date()).is_err(),
            "{corruption}"
        );
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err());
    }
}

#[test]
fn closed_repair_scope_rolls_back_or_recovers_all_rows_claims_history_and_receipt() {
    // Keeps the settle pass off: it witnesses the scope history of host-decided cases (M4).
    crate::data::tests::keep_pin_repair_cases();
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
        let (record, request) = ready(&mut store, true);
        let saved = store
            .inspect_pin_repair(store.token(), record.case())
            .unwrap();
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
        assert_eq!(
            store
                .inspect_pin_repair(store.token(), record.case())
                .unwrap(),
            saved
        );
        let after = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), after);
    }
}

#[test]
fn closed_repair_scope_crash_child() {
    // Keeps the settle pass off: it witnesses the scope history of host-decided cases (M4).
    crate::data::tests::keep_pin_repair_cases();
    let Ok(path) = std::env::var("PHI_SCOPE_HISTORY_CRASH_DATA") else {
        return;
    };
    let path = std::path::PathBuf::from(path);
    let mut lock = locking::AccountLock::acquire(path.parent().unwrap()).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let operation = if std::env::var_os("PHI_SCOPE_HISTORY_CRASH_DELETION").is_some() {
        204
    } else if std::env::var_os("PHI_SCOPE_HISTORY_CRASH_CHOICE").is_some() {
        249
    } else {
        244
    };
    let request = conversion(&store, operation);
    if std::env::var("PHI_SCOPE_HISTORY_CRASH_PHASE").unwrap() == "uncommitted" {
        let planned = plan(&store.db, &request).unwrap().unwrap().unwrap();
        let stamp = planned
            .overwritten
            .map(|floor| store.control.reserve(1123, floor).unwrap());
        let Mutation::ApplyPinScope(mut plan) = planned.mutation else {
            panic!()
        };
        scope_conversion::seal(&mut plan, stamp, 1123).unwrap();
        let (view, sequence) = header(&store.db).unwrap();
        let revision = StoreRevision::new(view + 1).unwrap();
        let sequence = sequence + 1;
        let tx = store.db.transaction().unwrap();
        scope_conversion::apply(&tx, &plan, |_| Ok(())).unwrap();
        tx.execute(
            "UPDATE store_meta SET view_revision=?,storage_commit_sequence=?",
            params![revision.get(), sequence],
        )
        .unwrap();
        let outcome = Outcome::Changed(revision);
        tx.execute(
            "INSERT INTO command_receipts VALUES(?,?,1,1,?,?,?)",
            params![
                request.operation.as_bytes().as_slice(),
                request.digest().as_slice(),
                outcome.encode(),
                revision.get(),
                sequence
            ],
        )
        .unwrap();
        scope_conversion::finish(&tx, &plan, || Ok(())).unwrap();
        std::process::exit(71);
    }
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(_)
    ));
    std::process::exit(72);
}

#[test]
fn closed_repair_scope_recovers_process_exit_with_exact_history_and_apply_receipt() {
    // Keeps the settle pass off: it witnesses the scope history of host-decided cases (M4).
    crate::data::tests::keep_pin_repair_cases();
    for phase in ["uncommitted", "committed"] {
        let f = Fixture::new();
        let (request, saved) = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (record, request) = ready(&mut store, true);
            (
                request,
                store
                    .inspect_pin_repair(store.token(), record.case())
                    .unwrap()
                    .unwrap(),
            )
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
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .generation
                .get(),
            i64::from(phase == "committed")
        );
        let result = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(matches!(result, Outcome::Changed(_)));
        assert_eq!(
            store
                .inspect_pin_repair(store.token(), saved.record.case())
                .unwrap(),
            Some(saved)
        );
        let after = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), after);
    }
}

fn historical_collision(
    store: &mut Store<'_, '_>,
    split: bool,
    remove_current: bool,
) -> (crate::pin_repairs::Record, Request) {
    let (record, request) = ready(store, split);
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(_)
    ));
    if remove_current {
        // Synthetic historical-occupancy state: the original App rows and current
        // cursor/landing ledger have gone, while real immutable repair/conversion
        // history (including the exact original envelopes) remains.
        // This does not claim admission of deletion lifecycle kinds 24 through 29.
        store.commit_lifecycle(|db| {
        db.execute("DELETE FROM tab_assets WHERE tab_id IN(SELECT local_id FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0)", [])?;
        db.execute("DELETE FROM entity_cursors WHERE kind=4", [])?;
        db.execute("DELETE FROM unreadable_arrivals WHERE inferred_kind=4", [])?;
        db.execute("DELETE FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0", [])?;
        Ok(())
    }).unwrap();
    }
    let scope = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let choose = Request {
        store: request.store,
        operation: OperationId::from_bytes([248; 16]),
        expected_revision: None,
        command: Command::ChangePinScope(ChangeScope {
            source: scope.actual,
            target: Scope::App,
            generation: scope.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &choose, date()).unwrap(),
        Outcome::PinScopeRequested { .. }
    ));
    let convert = conversion(store, 249);
    (record, convert)
}

#[test]
fn closed_repair_scope_reserves_identity_after_current_rows_and_cursors_are_gone() {
    // Keeps the settle pass off: it witnesses the scope history of host-decided cases (M4).
    crate::data::tests::keep_pin_repair_cases();
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (record, convert) = historical_collision(&mut store, false, true);
    let saved = store
        .inspect_pin_repair(store.token(), record.case())
        .unwrap();
    // Source admission succeeds: refusal must come from the proposed identity,
    // rather than an unrelated unavailable owner, input, request or cursor gate.
    assert!(
        scope_conversion::source_plan(&store.db, &convert)
            .unwrap()
            .is_ok()
    );
    let before = f.scan();
    assert!(matches!(
        plan(&store.db, &convert).unwrap(),
        Err(Rejection::ScopeApplicationBlocked)
    ));
    assert_eq!(f.scan(), before);
    assert_eq!(
        store
            .inspect_pin_repair(store.token(), record.case())
            .unwrap(),
        saved
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn closed_repair_scope_retains_history_after_actual_metadata_retirement() {
    // Keeps the settle pass off: it witnesses the scope history of host-decided cases (M4).
    crate::data::tests::keep_pin_repair_cases();
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (record, request) = ready(&mut store, true);
    let result = store.execute_at(store.token(), &request, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)));
    let saved = store
        .inspect_pin_repair(store.token(), record.case())
        .unwrap();
    let history: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=31 AND target_identity=?",
            [request.operation.as_bytes().as_slice()],
            |r| r.get(0),
        )
        .unwrap();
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
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .inspect_pin_repair(store.token(), record.case())
            .unwrap(),
        saved
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=31 AND target_identity=?",
                [request.operation.as_bytes().as_slice()],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        history
    );
    let before = f.scan();
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        result
    );
    assert!(matches!(
        store
            .execute_at(store.token(), &application(&record), date())
            .unwrap(),
        Outcome::PinRepairResolved { .. }
    ));
    assert_eq!(f.scan(), before);
}

#[test]
fn closed_repair_scope_refuses_oversized_case_before_reading_its_body() {
    // Keeps the settle pass off: it witnesses the scope history of host-decided cases (M4).
    crate::data::tests::keep_pin_repair_cases();
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (record, request) = ready(&mut store, false);
    let before = f.scan();
    let tx = store.db.unchecked_transaction().unwrap();
    tx.execute(
        "UPDATE pin_identity_repairs SET case_record=zeroblob(?) WHERE operation_uuid=?",
        params![
            i64::try_from(wire::MAX_MESSAGE_BYTES + 1).unwrap(),
            record.case().as_bytes().as_slice()
        ],
    )
    .unwrap();
    assert!(matches!(
        scope_conversion::source_plan(&tx, &request).unwrap(),
        Err(Rejection::ScopeApplicationBlocked)
    ));
    tx.rollback().unwrap();
    assert_eq!(f.scan(), before);
}
