//! Explicit resolution starts from a real page, with no invented prior cursor.
use super::*;
use phi_core::pin_identity::resolution;
use phi_core::pins::Scope;
#[path = "data_sync_pin_alias_repair_tests.rs"]
mod alias_tests;
#[path = "data_sync_pin_repair_cases_tests.rs"]
mod cases_tests;
#[path = "data_sync_pin_incoming_reference_tests.rs"]
mod incoming_reference_tests;
#[path = "data_sync_pin_lifecycle_history_tests.rs"]
mod lifecycle_history_tests;
#[path = "data_sync_pin_repair_refresh_tests.rs"]
mod refresh_tests;
#[path = "data_sync_pin_runtime_repair_tests.rs"]
mod runtime_tests;
#[path = "data_sync_pin_repair_scope_tests.rs"]
mod scope_tests;

fn decision(record: &crate::pin_repairs::Record, keep: bool) -> Request {
    Request {
        store: record.store(),
        operation: OperationId::from_bytes([240; 16]),
        expected_revision: None,
        command: Command::RecordPinRepairDecision(resolution::Decision {
            case: record.case(),
            evidence_digest: record.digest(),
            generation: record.context().generation,
            sources: record
                .component()
                .sources
                .iter()
                .map(|s| (s.row.clone(), s.revision))
                .collect(),
            choices: record
                .component()
                .bindings
                .iter()
                .flat_map(|b| {
                    b.sources.iter().map(move |source| resolution::Choice {
                        contribution: resolution::Contribution {
                            candidate: b.candidate,
                            source: source.clone(),
                        },
                        action: if keep {
                            let partner = record
                                .component()
                                .sources
                                .iter()
                                .find(|s| &s.row == source)
                                .unwrap()
                                .partner
                                .as_ref()
                                .map(|peer| resolution::Contribution {
                                    candidate: record
                                        .component()
                                        .bindings
                                        .iter()
                                        .find(|b| b.sources.contains(peer))
                                        .unwrap()
                                        .candidate,
                                    source: peer.clone(),
                                });
                            resolution::Action::KeepNew { partner }
                        } else {
                            resolution::Action::Archive
                        },
                    })
                })
                .collect(),
        }),
    }
}

fn application(record: &crate::pin_repairs::Record) -> Request {
    Request {
        store: record.store(),
        operation: OperationId::from_bytes([241; 16]),
        expected_revision: None,
        command: Command::ApplyPinRepair(resolution::Apply {
            case: record.case(),
            evidence_digest: record.digest(),
            decision: OperationId::from_bytes([240; 16]),
            generation: record.context().generation,
        }),
    }
}

#[test]
fn pin_page_repair_application_establishes_identity_and_keeps_original_evidence_after_restart() {
    // Keeps the settle pass off: it witnesses a host's decision and application of a page case (M4).
    crate::data::tests::keep_pin_repair_cases();
    for keep in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(&mut store, &private, &proof, &[]);
        claim_tests::settle_empty(&mut store, &h, &private);
        let row = claim_tests::create(&mut store, 1, false, 230).remove(0);
        let key = identity(&store, &row);
        store
            .commit_lifecycle(|db| {
                db.execute(
                    "INSERT INTO tab_assets VALUES(?,0,0,x'00ff01',NULL,NULL)",
                    [row.as_str()],
                )?;
                db.execute(
                    "INSERT INTO tab_assets VALUES(?,1,1,x'000000ff',1,1)",
                    [row.as_str()],
                )?;
                Ok(())
            })
            .unwrap();
        let remote = pin(key.lineage(), "", "V", 1_000_000_000);
        let actual = arrival(1, &remote);
        drain(&mut store, &private, &proof, std::slice::from_ref(&actual));
        let record = crate::pin_repairs::pending_in_view(&store.db)
            .unwrap()
            .remove(0)
            .record;
        let choice = decision(&record, keep);
        assert!(matches!(
            store.execute_at(store.token(), &choice, date()).unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let before = store
            .inspect_pin_repair(store.token(), record.case())
            .unwrap()
            .unwrap();
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM entity_cursors WHERE kind=4",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        let request = application(&record);
        let outcome = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(
            matches!(outcome, Outcome::PinRepairResolved { .. }),
            "{outcome:?}"
        );
        let saved = store
            .inspect_pin_repair(store.token(), record.case())
            .unwrap()
            .unwrap();
        assert_eq!(saved.record, before.record);
        assert_eq!(saved.decision, before.decision);
        assert!(saved.resolved.is_some());
        let resolved = saved.resolved.as_ref().unwrap();
        assert!(
            matches!(&resolved.arrivals[0].origin, crate::pin_repairs::ArrivalOrigin::Unclaimed { birthday } if birthday=="birthday")
        );
        let encoded = resolved.encode(&saved.record, saved.decision.as_ref().unwrap());
        assert!(encoded.starts_with(b"phi-pin-repair-resolved-v2\0"));
        assert_eq!(
            crate::pin_repairs::Resolved::decode(&encoded).unwrap().2,
            *resolved
        );
        for end in [0, 1, 24, 25, encoded.len() / 2, encoded.len() - 1] {
            assert!(crate::pin_repairs::Resolved::decode(&encoded[..end]).is_err());
        }
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(crate::pin_repairs::Resolved::decode(&trailing).is_err());
        let mut corrupted = resolved.clone();
        corrupted.arrivals[0].origin = crate::pin_repairs::ArrivalOrigin::Unclaimed {
            birthday: String::new(),
        };
        assert!(
            crate::pin_repairs::Resolved::decode(
                &corrupted.encode(&record, saved.decision.as_ref().unwrap())
            )
            .is_err()
        );
        let (claim, version, accepted): (String, i64, Vec<u8>) = store.db.query_row("SELECT local_claim,server_version,server_payload FROM entity_cursors WHERE kind=4 AND identity=?", [key.encode()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
        assert_eq!((claim, version, accepted), (row.as_str().into(), 1, remote));
        let title: String = store
            .db
            .query_row(
                "SELECT title FROM tab_rows WHERE local_id=?",
                [row.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(title, key.lineage());
        let created = saved.decision.as_ref().unwrap().plan.created();
        assert_eq!(created.len(), usize::from(keep));
        if keep {
            let p = &created[0];
            let (title, url): (String, String) = store
                .db
                .query_row(
                    "SELECT title,url FROM tab_rows WHERE local_id=?",
                    [p.row.as_str()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(
                (title, url),
                ("new pin 0".into(), "https://new-pin.test/0".into())
            );
            assert_ne!(p.identity, key);
            let assets: Vec<Vec<u8>> = store
                .db
                .prepare("SELECT bytes FROM tab_assets WHERE tab_id=? ORDER BY pane")
                .unwrap()
                .query_map([p.row.as_str()], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert_eq!(assets, vec![vec![0, 255, 1], vec![0, 0, 0, 255]]);
            assert!(
                !store
                    .db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE local_claim=?)",
                        [p.row.as_str()],
                        |r| r.get::<_, bool>(0)
                    )
                    .unwrap()
            );
        }
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let scan = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            outcome
        );
        assert_eq!(f.scan(), scan);
        assert_eq!(
            store
                .inspect_pin_repair(store.token(), record.case())
                .unwrap()
                .unwrap(),
            saved
        );
        let proof = fresh(&mut store, &private);
        let h = drain(&mut store, &private, &proof, &[actual]);
        if keep {
            let (attempt, j) = issue(&mut store, &h, &private, 211);
            assert!(
                j.artifact
                    .record()
                    .entries
                    .iter()
                    .any(|e| e.snapshot.key.identity == created[0].identity.encode())
            );
            complete(&mut store, attempt, &j, 2, 1).unwrap();
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

fn stage(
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
        .map(|(i, k)| {
            arrival(
                1,
                &pin(
                    k.lineage(),
                    if split { keys[1 - i].lineage() } else { "" },
                    if i == 0 { "V" } else { "W" },
                    1_000_000_000,
                ),
            )
        })
        .collect();
    drain(store, private, proof, &input);
    let mut cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
    assert_eq!(cases.len(), 1);
    (rows, cases.remove(0).record)
}

#[test]
fn pin_page_repair_application_recovers_cursor_raw_disposition_copies_and_receipt_together() {
    // Keeps the settle pass off: it witnesses a host's decision and application of a page case (M4).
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
        assert!(matches!(
            store
                .execute_at(store.token(), &decision(&record, true), date())
                .unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let before = f.scan();
        let request = application(&record);
        store.failure = failure;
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
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::PinRepairResolved { .. }
        ));
        let after = f.scan();
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::PinRepairResolved { .. }
        ));
        assert_eq!(f.scan(), after);
    }
}

#[test]
fn pin_page_repair_application_refuses_changed_or_contradictory_input_without_releasing_the_case() {
    // Keeps the settle pass off: it witnesses a host's decision and application of a page case (M4).
    crate::data::tests::keep_pin_repair_cases();
    for scenario in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (rows, record) = stage(&mut store, &private, &proof, false);
        assert!(matches!(
            store
                .execute_at(store.token(), &decision(&record, true), date())
                .unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let key = identity(&store, &rows[0]);
        let input = match scenario {
            0 | 1 => arrival(
                if scenario == 0 { 1 } else { 2 },
                &pin(key.lineage(), "", "W", 1_000_000_100),
            ),
            2 => deletion_tests::death(key.lineage(), 2),
            _ => unreachable!(),
        };
        drain(&mut store, &private, &proof, &[input]);
        let pending = store
            .inspect_pin_repair(store.token(), record.case())
            .unwrap();
        let clock = store.control.state().unwrap().high_water;
        let outcome = store
            .execute_at(store.token(), &application(&record), date())
            .unwrap();
        if scenario == 1 {
            let successor = pending
                .as_ref()
                .unwrap()
                .superseded
                .as_ref()
                .unwrap()
                .successor;
            assert!(matches!(outcome, Outcome::Rejected {
                reason: Rejection::PinIdentityRepairRequired(case), ..
            } if case == successor));
        } else {
            assert!(
                matches!(
                    outcome,
                    Outcome::Rejected {
                        reason: Rejection::RepairApplicationBlocked,
                        ..
                    }
                ),
                "scenario {scenario}: {outcome:?}"
            );
        }
        assert_eq!(
            store
                .inspect_pin_repair(store.token(), record.case())
                .unwrap(),
            pending
        );
        assert_eq!(store.control.state().unwrap().high_water, clock);
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM entity_cursors WHERE kind=4",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT title FROM tab_rows WHERE local_id=?",
                    [rows[0].as_str()],
                    |r| r.get::<_, String>(0)
                )
                .unwrap(),
            "new pin 0"
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn pin_page_repair_application_resolves_the_whole_split_component_with_separate_new_partners() {
    // Keeps the settle pass off: it witnesses a host's decision and application of a page case (M4).
    crate::data::tests::keep_pin_repair_cases();
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (rows, record) = stage(&mut store, &private, &proof, true);
    assert_eq!(record.component().sources.len(), 2);
    assert!(matches!(
        store
            .execute_at(store.token(), &decision(&record, true), date())
            .unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    assert!(matches!(
        store
            .execute_at(store.token(), &application(&record), date())
            .unwrap(),
        Outcome::PinRepairResolved { .. }
    ));
    let done = store
        .inspect_pin_repair(store.token(), record.case())
        .unwrap()
        .unwrap();
    let created = done.decision.as_ref().unwrap().plan.created();
    assert_eq!(created.len(), 2);
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT split_partner FROM tab_rows WHERE local_id=?",
                    [row.as_str()],
                    |r| r.get::<_, String>(0)
                )
                .unwrap(),
            rows[1 - i].as_str()
        );
        let copy = created
            .iter()
            .find(|p| &p.contribution.source == row)
            .unwrap();
        let peer = created
            .iter()
            .find(|p| p.contribution.source == rows[1 - i])
            .unwrap();
        assert_eq!(copy.partner.as_ref(), Some(&peer.row));
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT split_partner FROM tab_rows WHERE local_id=?",
                    [copy.row.as_str()],
                    |r| r.get::<_, String>(0)
                )
                .unwrap(),
            peer.row.as_str()
        );
    }
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM entity_cursors WHERE kind=4",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .inspect_pin_repair(store.token(), record.case())
            .unwrap()
            .unwrap(),
        done
    );
}
