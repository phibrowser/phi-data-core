//! The repair cases as a host reads them: both commands are built from the
//! listing alone, on a case that a real page staged.
use super::*;
use crate::data::pin_repair_cases::{OwnerKind, RepairCase};

fn decide(store: StoreId, case: &RepairCase, keep: bool) -> Request {
    Request {
        store,
        operation: OperationId::from_bytes([240; 16]),
        expected_revision: None,
        command: Command::RecordPinRepairDecision(resolution::Decision {
            case: case.case,
            evidence_digest: case.evidence_digest,
            generation: case.generation,
            sources: case.sources.clone(),
            choices: case
                .contributions
                .iter()
                .map(|c| resolution::Choice {
                    contribution: c.contribution.clone(),
                    action: if keep {
                        resolution::Action::KeepNew { partner: None }
                    } else {
                        resolution::Action::Archive
                    },
                })
                .collect(),
        }),
    }
}

fn apply(store: StoreId, case: &RepairCase) -> Request {
    Request {
        store,
        operation: OperationId::from_bytes([241; 16]),
        expected_revision: None,
        command: Command::ApplyPinRepair(resolution::Apply {
            case: case.case,
            evidence_digest: case.evidence_digest,
            decision: case.decision.as_ref().unwrap().operation,
            generation: case.generation,
        }),
    }
}

#[test]
fn a_host_builds_the_decision_and_the_application_from_the_listed_case_alone() {
    for keep in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        assert!(
            store
                .pin_repair_cases(store.token())
                .unwrap()
                .cases
                .is_empty()
        );
        let record = alias_tests::stage_alias(&mut store, &private, &proof);
        let id = store.token().store();

        let listed = store.pin_repair_cases(store.token()).unwrap();
        assert_eq!(listed.store, id);
        assert_eq!(listed.revision.get(), header(&store.db).unwrap().0);
        assert_eq!(listed.cases.len(), 1);
        let case = &listed.cases[0];
        assert_eq!(case.case, record.case());
        assert_eq!(case.evidence_digest, record.digest());
        assert_eq!(case.generation, record.context().generation);
        assert!(case.decidable);
        assert!(case.decision.is_none());
        let mut sources: Vec<_> = record
            .component()
            .sources
            .iter()
            .map(|s| (s.row.clone(), s.revision))
            .collect();
        sources.sort();
        assert_eq!(case.sources, sources);
        let contributions: usize = record
            .component()
            .bindings
            .iter()
            .map(|b| b.sources.len())
            .sum();
        assert!(contributions > 0);
        assert_eq!(case.contributions.len(), contributions);
        for c in &case.contributions {
            assert_eq!((c.owner_kind, c.owner_group), (OwnerKind::App, 0));
            assert!(
                case.sources
                    .iter()
                    .any(|(row, _)| row == &c.contribution.source)
            );
        }
        assert!(
            case.contributions
                .windows(2)
                .all(|w| w[0].contribution < w[1].contribution),
            "the canonical order of a decision's choices"
        );

        // The decision built from the listing is the command that the record
        // itself gives, and the Store takes it.
        let choice = decide(id, case, keep);
        assert_eq!(choice, decision(&record, keep));
        assert!(matches!(
            store.execute_at(store.token(), &choice, date()).unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));

        // A decided case stays listed, with the decision's operation and the
        // rows that it allocated, until the application.
        let decided = store.pin_repair_cases(store.token()).unwrap();
        assert_eq!(decided.revision.get(), header(&store.db).unwrap().0);
        assert!(decided.revision > listed.revision);
        assert_eq!(decided.cases.len(), 1);
        let case = &decided.cases[0];
        assert_eq!(case.contributions, listed.cases[0].contributions);
        assert_eq!(case.sources, listed.cases[0].sources);
        let recorded = store
            .inspect_pin_repair(store.token(), case.case)
            .unwrap()
            .unwrap()
            .decision
            .unwrap();
        let written = case.decision.as_ref().unwrap();
        assert_eq!(written.operation, OperationId::from_bytes([240; 16]));
        assert_eq!(written.planned.len(), usize::from(keep) * contributions);
        assert_eq!(written.planned.len(), recorded.plan.created().len());
        for (planned, new) in written.planned.iter().zip(recorded.plan.created()) {
            assert_eq!(planned.contribution, new.contribution);
            assert_eq!(planned.row, new.row);
            assert_eq!(planned.partner, new.partner);
            assert!(
                !store
                    .db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                        [planned.row.as_str()],
                        |r| r.get::<_, bool>(0)
                    )
                    .unwrap(),
                "a planned row does not exist before the application"
            );
        }

        let application_request = apply(id, case);
        assert_eq!(application_request, application(&record));
        assert!(matches!(
            store
                .execute_at(store.token(), &application_request, date())
                .unwrap(),
            Outcome::PinRepairResolved { .. }
        ));

        // A resolved case is no longer listed; its history stays readable.
        let after = store.pin_repair_cases(store.token()).unwrap();
        assert!(after.cases.is_empty());
        assert!(after.revision > decided.revision);
        assert!(
            store
                .inspect_pin_repair(store.token(), record.case())
                .unwrap()
                .unwrap()
                .resolved
                .is_some()
        );
    }
}

#[test]
fn a_host_pairs_two_kept_contributions_of_one_owner_group_from_the_listing() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (_, _, record) = alias_tests::stage_alias_split(&mut store, &private, &proof, false);
    let id = store.token().store();
    let listed = store.pin_repair_cases(store.token()).unwrap();
    assert_eq!(listed.cases.len(), 1);
    let case = &listed.cases[0];
    assert_eq!(case.sources.len(), 2);
    assert!(
        case.sources[0].0 < case.sources[1].0,
        "sources in row order"
    );
    assert_eq!(case.contributions.len(), 2);
    assert!(case.contributions[0].contribution < case.contributions[1].contribution);
    assert_eq!(
        case.contributions[0].owner_group, case.contributions[1].owner_group,
        "both Pins have one owner, so the host may pair them"
    );
    // The host keeps both and pairs them with each other. Only the listing
    // is used; the result is the command that the record itself gives.
    let partner = |index: usize| case.contributions[1 - index].contribution.clone();
    let choice = Request {
        store: id,
        operation: OperationId::from_bytes([240; 16]),
        expected_revision: None,
        command: Command::RecordPinRepairDecision(resolution::Decision {
            case: case.case,
            evidence_digest: case.evidence_digest,
            generation: case.generation,
            sources: case.sources.clone(),
            choices: (0..2)
                .map(|index| resolution::Choice {
                    contribution: case.contributions[index].contribution.clone(),
                    action: resolution::Action::KeepNew {
                        partner: Some(partner(index)),
                    },
                })
                .collect(),
        }),
    };
    let Command::RecordPinRepairDecision(built) = &choice.command else {
        unreachable!()
    };
    let Command::RecordPinRepairDecision(mut expected) = decision(&record, true).command else {
        unreachable!()
    };
    expected.sources.sort();
    expected
        .choices
        .sort_by(|a, b| a.contribution.cmp(&b.contribution));
    assert_eq!(built, &expected);
    assert!(matches!(
        store.execute_at(store.token(), &choice, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let decided = store.pin_repair_cases(store.token()).unwrap();
    let case = &decided.cases[0];
    let planned = &case.decision.as_ref().unwrap().planned;
    assert_eq!(planned.len(), 2);
    assert_eq!(planned[0].partner.as_ref(), Some(&planned[1].row));
    assert_eq!(planned[1].partner.as_ref(), Some(&planned[0].row));
    assert_ne!(planned[0].row, planned[1].row);
    assert!(matches!(
        store
            .execute_at(store.token(), &apply(id, case), date())
            .unwrap(),
        Outcome::PinRepairResolved { .. }
    ));
    assert!(
        store
            .pin_repair_cases(store.token())
            .unwrap()
            .cases
            .is_empty()
    );
    for row in planned {
        assert!(
            store
                .db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                    [row.row.as_str()],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap(),
            "the application made the planned row"
        );
    }
}

#[test]
fn the_listing_needs_the_current_mount_and_writes_nothing() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    alias_tests::stage_alias(&mut store, &private, &proof);
    let before = header(&store.db).unwrap();
    let changes = store.db.total_changes();
    let first = store.pin_repair_cases(store.token()).unwrap();
    let second = store.pin_repair_cases(store.token()).unwrap();
    assert_eq!(first, second);
    assert_eq!(header(&store.db).unwrap(), before);
    assert_eq!(store.db.total_changes(), changes);
    let mut stale = store.token();
    stale.generation = stale.generation.wrapping_add(1);
    assert!(store.pin_repair_cases(stale).is_err());
}
