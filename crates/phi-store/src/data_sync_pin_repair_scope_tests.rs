//! Existing physical repairs settle before a later desired scope conversion.
use super::*;
use phi_core::pins::scope::CancelScope;
#[path = "data_sync_pin_scope_history_tests.rs"]
mod history_tests;

#[test]
fn completed_physical_repair_allows_later_scope_conversion_without_losing_history() {
    // Keeps the settle pass off: it witnesses the physical-scope repair of a host's decision (M4).
    crate::data::tests::keep_pin_repair_cases();
    for keep in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (rows, record) = stage_for_history(&mut store, &private, &proof, false);
        store
            .execute_at(store.token(), &decision(&record, keep), date())
            .unwrap();
        land(
            &mut store,
            &private,
            &proof,
            b"repair-history-choice",
            &[arrival(3, &setting("profile", 2_000_000_000))],
        );
        let repair = application(&record);
        let repaired = store.execute_at(store.token(), &repair, date()).unwrap();
        assert!(matches!(repaired, Outcome::PinRepairResolved { .. }));
        let saved = store
            .inspect_pin_repair(store.token(), record.case())
            .unwrap();
        let pending = store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .pending
            .unwrap();
        let convert = Request {
            store: record.store(),
            operation: OperationId::from_bytes([244; 16]),
            expected_revision: None,
            command: Command::ApplyPinScope(phi_core::pins::scope::ApplyScope {
                transition: pending.operation,
                desired_revision: pending.revision,
            }),
        };
        let result = store.execute_at(store.token(), &convert, date()).unwrap();
        assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
        let scope = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!(
            (scope.actual, scope.desired),
            (Scope::Profile, Scope::Profile)
        );
        assert_eq!(scope.generation.get(), 1);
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
                    "SELECT local_claim FROM entity_cursors WHERE kind=4",
                    [],
                    |r| r.get::<_, String>(0)
                )
                .unwrap(),
            rows[0].as_str()
        );
        let format: i64 = store
            .db
            .query_row(
                "SELECT format_version FROM lifecycle_journals WHERE kind=31 AND target_identity=?",
                [convert.operation.as_bytes().as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(format, 12);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &convert, date()).unwrap(),
            result
        );
        assert_eq!(
            store.execute_at(store.token(), &repair, date()).unwrap(),
            repaired
        );
        assert_eq!(f.scan(), before);
    }
}

// Subsequent pulls contain only new input, rather than re-encrypting metadata
// at an already accepted server version (which correctly quarantines it).
fn stage_for_history(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    split: bool,
) -> (Vec<LocalTabId>, crate::pin_repairs::Record) {
    app_scope(store);
    let h = drain(store, private, proof, &[]);
    claim_tests::settle_empty(store, &h, private);
    let rows = claim_tests::create(store, if split { 2 } else { 1 }, split, 230);
    let keys: Vec<_> = rows.iter().map(|r| identity(store, r)).collect();
    let input: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            arrival(
                1,
                &pin(
                    key.lineage(),
                    if split { keys[1 - i].lineage() } else { "" },
                    if i == 0 { "V" } else { "W" },
                    1_000_000_000,
                ),
            )
        })
        .collect();
    land(store, private, proof, b"repair-history-case", &input);
    let mut cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
    assert_eq!(cases.len(), 1);
    (rows, cases.remove(0).record)
}

pub(super) fn setting(scope: &str, stamp: i64) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::Setting(phi_core::wire::SettingEntity {
            values: [(
                "PhiPinnedTabScope".into(),
                SettingValue::string(scope, stamp),
            )]
            .into(),
            unknown: vec![0xa0, 6, 73],
        })),
        unknown: vec![0xa0, 6, 74],
    }
    .encode()
}

#[test]
fn physical_repair_rechecks_choice_and_held_settings_before_using_a_plan() {
    // Keeps the settle pass off: it witnesses the physical-scope repair of a host's decision (M4).
    crate::data::tests::keep_pin_repair_cases();
    for changed_choice in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (_, record) = stage(&mut store, &private, &proof, false);
        store
            .execute_at(store.token(), &decision(&record, false), date())
            .unwrap();
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(3, &setting("profile", 2_000_000_000))],
        );
        let request = application(&record);
        let planned = plan(&store.db, &request).unwrap().unwrap().unwrap();
        assert!(planned.overwritten.is_none());
        let Mutation::ApplyPinRepair(planned) = planned.mutation else {
            panic!()
        };
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(
                4,
                &setting(
                    if changed_choice {
                        "space"
                    } else {
                        "future-scope"
                    },
                    3_000_000_000,
                ),
            )],
        );
        let before = f.scan();
        let revision = StoreRevision::new(header(&store.db).unwrap().0 + 1).unwrap();
        {
            let tx = store.db.transaction().unwrap();
            assert_eq!(
                crate::data::pins::apply_repair(&tx, &planned, None, date(), revision, |_| Ok(())),
                Err(Error::RecoveryRequired)
            );
        }
        assert_eq!(f.scan(), before);
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::PinRepairResolved { .. }
        ));
    }
}

#[test]
fn physical_repair_precedes_local_or_remote_cancellation_without_orphaning_generation() {
    // Keeps the settle pass off: it witnesses the physical-scope repair of a host's decision (M4).
    crate::data::tests::keep_pin_repair_cases();
    for remote in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (_, record) = stage(&mut store, &private, &proof, true);
        store
            .execute_at(store.token(), &decision(&record, true), date())
            .unwrap();
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(3, &setting("profile", 2_000_000_000))],
        );
        let scope = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        let pending = scope.pending.as_ref().unwrap();
        let mut cancel = Request {
            store: record.store(),
            operation: OperationId::from_bytes([232; 16]),
            expected_revision: None,
            command: Command::CancelPinScope(CancelScope {
                transition: pending.operation,
                desired_revision: pending.revision,
            }),
        };
        if remote {
            drain(
                &mut store,
                &private,
                &proof,
                &[arrival(4, &setting("app", 3_000_000_000))],
            );
            assert_eq!(store.db.query_row("SELECT disposition FROM unreadable_arrivals WHERE inferred_kind=1 AND server_version=4", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
        } else {
            assert!(
                matches!(store.execute_at(store.token(), &cancel, date()).unwrap(), Outcome::Rejected { reason: Rejection::PinIdentityRepairRequired(id), .. } if id == record.case())
            );
        }
        assert_eq!(
            store.inspect_pin_scope(store.token()).unwrap(),
            Some(scope.clone())
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let applied = store
            .execute_at(store.token(), &application(&record), date())
            .unwrap();
        assert!(
            matches!(applied, Outcome::PinRepairResolved { .. }),
            "{applied:?}"
        );
        assert_eq!(
            store.inspect_pin_scope(store.token()).unwrap(),
            Some(scope.clone())
        );
        if remote {
            // Retry the original held envelope without server redelivery.
            let proof = fresh(&mut store, &private);
            drain(&mut store, &private, &proof, &[]);
            assert_ne!(store.db.query_row("SELECT disposition FROM unreadable_arrivals WHERE inferred_kind=1 AND server_version=4", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
        } else {
            cancel.operation = OperationId::from_bytes([233; 16]);
            assert!(!matches!(
                store.execute_at(store.token(), &cancel, date()).unwrap(),
                Outcome::Rejected { .. }
            ));
        }
        let current = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!((current.actual, current.desired), (Scope::App, Scope::App));
        assert!(current.pending.is_none());
        assert_eq!(current.generation.get(), scope.generation.get() + 1);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .execute_at(store.token(), &application(&record), date())
                .unwrap(),
            applied
        );
    }
}

#[test]
fn unknown_scope_input_is_preserved_while_existing_physical_repair_completes() {
    // Keeps the settle pass off: it witnesses the physical-scope repair of a host's decision (M4).
    crate::data::tests::keep_pin_repair_cases();
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (_, record) = stage(&mut store, &private, &proof, false);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(3, &setting("future-scope", 2_000_000_000))],
    );
    let scope = store.inspect_pin_scope(store.token()).unwrap();
    let held = |db: &Connection| {
        db.query_row("SELECT envelope,reason,disposition FROM unreadable_arrivals WHERE inferred_kind=1 AND server_version=3", [], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))).unwrap()
    };
    let before = held(&store.db);
    assert_eq!((before.1, before.2), (3, 0));
    store
        .execute_at(store.token(), &decision(&record, false), date())
        .unwrap();
    assert!(matches!(
        store
            .execute_at(store.token(), &application(&record), date())
            .unwrap(),
        Outcome::PinRepairResolved { .. }
    ));
    assert_eq!(held(&store.db), before);
    assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), scope);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn newer_pin_input_refreshes_only_existing_cases_while_scope_is_pending() {
    // Keeps the settle pass off: it witnesses the physical-scope repair of a host's decision (M4).
    crate::data::tests::keep_pin_repair_cases();
    for same_page in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(&mut store, &private, &proof, &[]);
        claim_tests::settle_empty(&mut store, &h, &private);
        let rows = claim_tests::create(&mut store, 2, false, 230);
        let key = identity(&store, &rows[0]);
        let unrelated_key = identity(&store, &rows[1]);
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &pin(key.lineage(), "", "V", 1_000_000_000))],
        );
        let record = crate::pin_repairs::pending_in_view(&store.db)
            .unwrap()
            .remove(0)
            .record;
        store
            .execute_at(store.token(), &decision(&record, false), date())
            .unwrap();
        let scope_input = arrival(3, &setting("profile", 2_000_000_000));
        let newer = arrival(2, &pin(key.lineage(), "", "W", 1_000_000_001));
        let unrelated = arrival(1, &pin(unrelated_key.lineage(), "", "V", 1000));
        if same_page {
            drain(
                &mut store,
                &private,
                &proof,
                &[scope_input, newer, unrelated],
            );
        } else {
            drain(&mut store, &private, &proof, &[scope_input]);
            drain(&mut store, &private, &proof, &[newer, unrelated]);
        }
        let scope = store.inspect_pin_scope(store.token()).unwrap();
        let cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
        assert_eq!(cases.len(), 2, "same_page={same_page}");
        let next = cases.iter().find(|p| p.is_pending()).unwrap();
        assert!(next.decision.is_none());
        let archived = cases
            .iter()
            .find(|p| p.record.case() == record.case())
            .unwrap();
        assert_eq!(
            archived.superseded.as_ref().unwrap().successor,
            next.record.case()
        );
        assert!(archived.resolved.is_none());
        assert!(
            matches!(store.execute_at(store.token(), &application(&record), date()).unwrap(), Outcome::Rejected { reason: Rejection::PinIdentityRepairRequired(id), .. } if id == next.record.case())
        );
        let mut choice = decision(&next.record, true);
        choice.operation = OperationId::from_bytes([242; 16]);
        let mut apply = application(&next.record);
        apply.operation = OperationId::from_bytes([243; 16]);
        let Command::ApplyPinRepair(command) = &mut apply.command else {
            unreachable!()
        };
        command.decision = choice.operation;
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        store.execute_at(store.token(), &choice, date()).unwrap();
        let applied = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(
            matches!(applied, Outcome::PinRepairResolved { .. }),
            "{applied:?}"
        );
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), scope);
        let (claims, version): (i64, i64) = store
            .db
            .query_row(
                "SELECT count(*),max(server_version) FROM entity_cursors WHERE kind=4",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((claims, version), (1, 2));
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn existing_pin_repair_applies_in_actual_scope_after_remote_choice_and_restart() {
    // Keeps the settle pass off: it witnesses the physical-scope repair of a host's decision (M4).
    crate::data::tests::keep_pin_repair_cases();
    for decided in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (_, record) = stage(&mut store, &private, &proof, false);
        let choice = decision(&record, true);
        let old = decided.then(|| store.execute_at(store.token(), &choice, date()).unwrap());
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(3, &setting("profile", 2_000_000_000))],
        );
        let scope = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!((scope.actual, scope.desired), (Scope::App, Scope::Profile));
        assert!(scope.pending.is_some());
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let recorded = store.execute_at(store.token(), &choice, date()).unwrap();
        assert!(matches!(
            recorded,
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        if let Some(old) = old {
            assert_eq!(old, recorded);
        }
        let apply = application(&record);
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(
            matches!(result, Outcome::PinRepairResolved { .. }),
            "{result:?}"
        );
        assert_eq!(
            store.inspect_pin_scope(store.token()).unwrap(),
            Some(scope.clone())
        );
        let saved = store
            .inspect_pin_repair(store.token(), record.case())
            .unwrap()
            .unwrap();
        let raw = saved
            .resolved
            .as_ref()
            .unwrap()
            .encode(&record, saved.decision.as_ref().unwrap());
        assert!(raw.starts_with(b"phi-pin-repair-resolved-v3\0"));
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .inspect_pin_repair(store.token(), record.case())
                .unwrap(),
            Some(saved)
        );
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(before, f.scan());
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), Some(scope));
    }
}

#[test]
fn physical_repair_rolls_back_or_recovers_its_exact_receipt_at_every_write_boundary() {
    // Keeps the settle pass off: it witnesses the physical-scope repair of a host's decision (M4).
    crate::data::tests::keep_pin_repair_cases();
    for failure in [
        Some(Failure::PinRow(0)),
        Some(Failure::Asset(0)),
        Some(Failure::PinRow(2)),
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
        let (_, record) = stage(&mut store, &private, &proof, false);
        store
            .execute_at(store.token(), &decision(&record, true), date())
            .unwrap();
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(3, &setting("profile", 2_000_000_000))],
        );
        let scope = store.inspect_pin_scope(store.token()).unwrap();
        let before = f.scan();
        store.failure = failure;
        let request = application(&record);
        let result = store.execute_at(store.token(), &request, date());
        assert_eq!(
            result.is_err(),
            failure.is_some(),
            "{failure:?}: {result:?}"
        );
        if failure == Some(Failure::Commit) {
            assert_eq!(result, Err(Error::CommitOutcomeUnknown));
        }
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let committed = failure.is_none() || failure == Some(Failure::Commit);
        assert_eq!(
            store
                .inspect_pin_repair(store.token(), record.case())
                .unwrap()
                .unwrap()
                .resolved
                .is_some(),
            committed
        );
        if !committed {
            assert_eq!(before, f.scan(), "{failure:?}");
        }
        let outcome = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(matches!(outcome, Outcome::PinRepairResolved { .. }));
        let after = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            outcome
        );
        assert_eq!(after, f.scan());
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), scope);
    }
}

#[test]
fn physical_repair_completion_requires_original_choice_even_after_cancellation() {
    // Keeps the settle pass off: it witnesses the physical-scope repair of a host's decision (M4).
    crate::data::tests::keep_pin_repair_cases();
    for corruption in 0..8 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (_, record) = stage(&mut store, &private, &proof, false);
        store
            .execute_at(store.token(), &decision(&record, false), date())
            .unwrap();
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(3, &setting("profile", 2_000_000_000))],
        );
        let pending = store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .pending
            .unwrap();
        assert!(matches!(
            store
                .execute_at(store.token(), &application(&record), date())
                .unwrap(),
            Outcome::PinRepairResolved { .. }
        ));
        let saved = store
            .inspect_pin_repair(store.token(), record.case())
            .unwrap()
            .unwrap();
        let cancel = Request {
            store: record.store(),
            operation: OperationId::from_bytes([239; 16]),
            expected_revision: None,
            command: Command::CancelPinScope(CancelScope {
                transition: pending.operation,
                desired_revision: pending.revision,
            }),
        };
        store.execute_at(store.token(), &cancel, date()).unwrap();
        assert!(
            store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .pending
                .is_none()
        );
        let mut completion = saved.resolved.clone().unwrap();
        if corruption == 0 {
            store
                .db
                .execute(
                    "DELETE FROM lifecycle_journals WHERE operation_uuid=?",
                    [pending.operation.as_bytes().as_slice()],
                )
                .unwrap();
        } else {
            let proof = completion.physical_scope.as_mut().unwrap();
            match corruption {
                1 => proof.pending.as_mut().unwrap().digest = Some([0; 32]),
                2 => proof.pending.as_mut().unwrap().sequence += 1,
                3 => proof.generation = phi_core::ids::Generation::new(1).unwrap(),
                4 => proof.actual = Scope::Space,
                5 => proof.pending.as_mut().unwrap().operation = application(&record).operation,
                6 | 7 => (),
                _ => unreachable!(),
            }
            if corruption == 6 {
                completion.physical_scope = None;
            }
            if corruption == 7 {
                store
                    .db
                    .execute("UPDATE pin_identity_repairs SET status=2", [])
                    .unwrap();
            }
            let raw = completion.encode(&record, saved.decision.as_ref().unwrap());
            store.db.execute("UPDATE pin_identity_repairs SET case_record=?,resolution_digest=? WHERE operation_uuid=?", params![raw, Sha256::digest(&raw).as_slice(), record.case().as_bytes().as_slice()]).unwrap();
        }
        // This checks the actual dependency reader, not merely checkpoint drift.
        assert!(
            crate::pin_repairs::read(&store.db, record.case()).is_err(),
            "{corruption}"
        );
        assert!(
            store
                .execute_at(store.token(), &application(&record), date())
                .is_err()
        );
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err());
    }
}

#[test]
fn physical_repair_crash_child() {
    // Keeps the settle pass off: it witnesses the physical-scope repair of a host's decision (M4).
    crate::data::tests::keep_pin_repair_cases();
    let Ok(path) = std::env::var("PHI_PHYSICAL_REPAIR_CRASH_DATA") else {
        return;
    };
    let path = std::path::PathBuf::from(path);
    let mut lock = locking::AccountLock::acquire(path.parent().unwrap()).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let record = crate::pin_repairs::pending_in_view(&store.db)
        .unwrap()
        .remove(0)
        .record;
    let request = application(&record);
    if std::env::var("PHI_PHYSICAL_REPAIR_CRASH_PHASE").unwrap() == "uncommitted" {
        let planned = plan(&store.db, &request).unwrap().unwrap().unwrap();
        let stamp = planned
            .overwritten
            .map(|floor| store.control.reserve(1123, floor).unwrap());
        let Mutation::ApplyPinRepair(plan) = planned.mutation else {
            panic!()
        };
        let (view, sequence) = header(&store.db).unwrap();
        let revision = StoreRevision::new(view + 1).unwrap();
        let sequence = sequence + 1;
        let tx = store.db.transaction().unwrap();
        crate::data::pins::apply_repair(&tx, &plan, stamp, date(), revision, |_| Ok(())).unwrap();
        tx.execute(
            "UPDATE store_meta SET view_revision=?,storage_commit_sequence=?",
            params![revision.get(), sequence],
        )
        .unwrap();
        crate::data::pins::finish_repair(&tx, &plan, &request, stamp, revision, sequence).unwrap();
        let outcome = Outcome::PinRepairResolved {
            revision,
            case: record.case(),
        };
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
        std::process::exit(71);
    }
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::PinRepairResolved { .. }
    ));
    std::process::exit(72);
}

#[test]
fn physical_repair_recovers_process_exit_before_commit_or_before_ack() {
    // Keeps the settle pass off: it witnesses the physical-scope repair of a host's decision (M4).
    crate::data::tests::keep_pin_repair_cases();
    for phase in ["uncommitted", "committed"] {
        let f = Fixture::new();
        let (record, scope) = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            let (_, record) = stage(&mut store, &private, &proof, true);
            store
                .execute_at(store.token(), &decision(&record, true), date())
                .unwrap();
            drain(
                &mut store,
                &private,
                &proof,
                &[arrival(3, &setting("profile", 2_000_000_000))],
            );
            (record, store.inspect_pin_scope(store.token()).unwrap())
        };
        let before = f.scan();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "data::tests::sync_tests::pin_tests::publication_tests::repair_page_tests::application_tests::scope_tests::physical_repair_crash_child", "--nocapture"])
            .env("PHI_PHYSICAL_REPAIR_CRASH_DATA", &f.path)
            .env("PHI_PHYSICAL_REPAIR_CRASH_PHASE", phase).output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(if phase == "committed" { 72 } else { 71 }),
            "{}",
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
                .inspect_pin_repair(store.token(), record.case())
                .unwrap()
                .unwrap()
                .resolved
                .is_some(),
            phase == "committed"
        );
        let request = application(&record);
        let result = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(matches!(result, Outcome::PinRepairResolved { .. }));
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), scope);
        let after = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), after);
    }
}

/// Follower category `IdentityRepair` (owner: physical repair owner; resume:
/// the explicit repair application commits). A pending stable-scope page repair
/// blocks the scope conversion; applying it lets the next Wake convert.
#[test]
fn follower_reports_identity_repair_until_the_stable_repair_applies() {
    // Keeps the settle pass off: it witnesses the physical-scope repair of a host's decision (M4).
    crate::data::tests::keep_pin_repair_cases();
    use crate::data::pin_scope::follower::{Dependency, Progress, Trigger};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (_, record) = stage_for_history(&mut store, &private, &proof, false);
    store
        .execute_at(store.token(), &decision(&record, false), date())
        .unwrap();
    land(
        &mut store,
        &private,
        &proof,
        b"repair-wait-choice",
        &[arrival(3, &setting("profile", 2_000_000_000))],
    );
    assert!(
        store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .pending
            .is_some()
    );
    let Progress::Waiting(wait) = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap()
    else {
        panic!("a pending physical repair must hold the conversion")
    };
    assert!(
        wait.dependencies
            .contains(&Dependency::IdentityRepair { case: None }),
        "{wait:?}"
    );
    assert!(!wait.dependencies.contains(&Dependency::LocalRecovery));
    // M4 acceptance G2.12: a reopen mid-wait reconstructs the same categories
    // from durable state alone.
    let scan = f.scan();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(f.scan(), scan);
    let Progress::Waiting(again) = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap()
    else {
        panic!("the reopened Store must still hold the conversion")
    };
    assert_eq!(again.dependencies, wait.dependencies);
    assert!(matches!(
        store
            .execute_at(store.token(), &application(&record), date())
            .unwrap(),
        Outcome::PinRepairResolved { .. }
    ));
    // The repair commit is the owner event: the same-time Wake re-evaluates.
    let progress = store
        .follow_pin_scope_at(store.token(), 1, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
}
