use super::*;
use phi_core::pin_identity::resolution as r;

pub(super) fn command(record: &Record, operation: u8, keep: bool) -> Request {
    let mut request = edit(0, operation, None, None);
    request.command = Command::RecordPinRepairDecision(r::Decision {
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
                b.sources.iter().map(move |s| r::Choice {
                    contribution: r::Contribution {
                        candidate: b.candidate,
                        source: s.clone(),
                    },
                    action: if keep {
                        r::Action::KeepNew { partner: None }
                    } else {
                        r::Action::Archive
                    },
                })
            })
            .collect(),
    });
    request
}
fn cursor_bytes(db: &Connection) -> Vec<Vec<rusqlite::types::Value>> {
    let mut q = db
        .prepare("SELECT * FROM entity_cursors ORDER BY kind,identity")
        .unwrap();
    q.query_map([], |r| {
        (0..r.as_ref().column_count()).map(|i| r.get(i)).collect()
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

#[test]
fn archive_and_keep_new_choices_are_atomic_immutable_and_do_not_complete_the_case() {
    for keep in [false, true] {
        let f = fixture(0);
        let mut db = f.connection();
        let record = supported(&mut db);
        stage(&mut db, &record);
        let cursors = cursor_bytes(&db);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let request = command(&record, 130, keep);
        let expected = Outcome::PinRepairDecisionRecorded {
            revision: StoreRevision::new(2).unwrap(),
            case: case_id(),
        };
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            expected
        );
        assert_eq!(store.control.state().unwrap().high_water, 5000);
        let pending = store
            .inspect_pin_repair(store.token(), case_id())
            .unwrap()
            .unwrap();
        assert_eq!(pending.record.encode(), record.encode());
        let decision = pending.decision.unwrap();
        assert_eq!(decision.plan.created().len(), usize::from(keep));
        if keep {
            let new = &decision.plan.created()[0];
            assert_ne!(new.row, id("pin-a"));
            assert_ne!(new.identity, record.component().sources[0].identity);
        }
        assert_eq!(cursor_bytes(&store.db), cursors);
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap(),
            1
        );
        expect_repair(&mut store, &edit(0, 131, Some("still protected"), None));
        let mut unrelated = crate::data::tests::request(132, "unrelated bookmark");
        unrelated.expected_revision = None;
        assert!(matches!(
            store.execute_at(store.token(), &unrelated, date()).unwrap(),
            Outcome::Changed(_)
        ));
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan().digest();
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            expected
        );
        let restored = store
            .inspect_pin_repair(store.token(), case_id())
            .unwrap()
            .unwrap();
        assert_eq!(restored.decision.as_ref(), Some(&decision));
        assert_eq!(restored.record, record);
        assert_eq!(f.scan().digest(), before);
        let mut changed = request.clone();
        let Command::RecordPinRepairDecision(d) = &mut changed.command else {
            panic!()
        };
        d.choices[0].action = if keep {
            r::Action::Archive
        } else {
            r::Action::KeepNew { partner: None }
        };
        assert_eq!(
            store.execute_at(store.token(), &changed, date()),
            Err(Error::OperationIdConflict)
        );
        changed.operation = OperationId::from_bytes([133; 16]);
        assert!(matches!(
            store.execute_at(store.token(), &changed, date()).unwrap(),
            Outcome::Rejected {
                reason: Rejection::RepairDecisionAlreadyRecorded,
                ..
            }
        ));
        let mut db = f.connection();
        let mut tx = db.transaction().unwrap();
        assert!(repairs::stage(&mut tx, &record).unwrap().replay);
        tx.commit().unwrap();
        assert_eq!(
            store
                .inspect_pin_repair(store.token(), case_id())
                .unwrap()
                .unwrap()
                .decision,
            Some(decision)
        );
    }
}

#[test]
fn stale_incomplete_and_colliding_decisions_do_not_allocate_or_change_the_case() {
    // Keeps the settle pass off: it witnesses a host's decision on an open case (M4).
    crate::data::tests::keep_pin_repair_cases();
    for fault in 0..7 {
        let f = fixture(0);
        let mut db = f.connection();
        let mut record = supported(&mut db);
        let operation = OperationId::from_bytes([134; 16]);
        if fault == 5 {
            record = with_target(
                &record,
                phi_core::ids::generate_local_tab_id(record.store(), operation, 0),
                record.component().pins[0].allocation.target.clone(),
            );
        } else if fault == 6 {
            record = with_target(
                &record,
                id("future-reservation"),
                Key::new(
                    phi_core::ids::generate_pin_lineage(record.store(), operation, 0)
                        .as_str()
                        .into(),
                    wire::PinOwner::App,
                )
                .unwrap(),
            );
        }
        stage(&mut db, &record);
        let mut c = command(&record, 134, true);
        let Command::RecordPinRepairDecision(d) = &mut c.command else {
            panic!()
        };
        match fault {
            0 => d.evidence_digest[0] ^= 1,
            1 => d.generation = Generation::new(5).unwrap(),
            2 => d.sources[0].1 = StoreRevision::new(1).unwrap(),
            3 => d.choices.clear(),
            4 => d.choices.push(d.choices[0].clone()),
            _ => {}
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = store
            .inspect_pin_repair(store.token(), case_id())
            .unwrap()
            .unwrap();
        assert!(
            matches!(
                store.execute_at(store.token(), &c, date()).unwrap(),
                Outcome::Rejected {
                    reason: Rejection::StaleRepairEvidence | Rejection::InvalidRepairDecision,
                    ..
                }
            ),
            "{fault}"
        );
        assert_eq!(
            store.control.state().unwrap().high_water,
            if fault >= 5 { 80 } else { 5000 }
        );
        assert_eq!(header(&store.db).unwrap(), (1, 4));
        assert_eq!(
            store
                .inspect_pin_repair(store.token(), case_id())
                .unwrap()
                .unwrap(),
            before
        );
    }
}

#[test]
fn decision_case_and_receipt_rollback_together_at_every_boundary() {
    for failure in [
        Some(Failure::Reservation),
        Some(Failure::Row),
        Some(Failure::Intent),
        Some(Failure::Sequence),
        Some(Failure::Receipt),
        Some(Failure::Commit),
        None,
    ] {
        let f = fixture(0);
        let mut db = f.connection();
        let record = supported(&mut db);
        stage(&mut db, &record);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        store.failure = failure;
        if failure.is_none() {
            store.db.execute_batch("CREATE TEMP TRIGGER abort_repair_receipt BEFORE INSERT ON command_receipts BEGIN SELECT RAISE(ABORT,'synthetic receipt failure'); END;").unwrap();
        }
        let before = f.scan().digest();
        let c = command(&record, 135, true);
        assert!(matches!(
            store.execute_at(store.token(), &c, date()),
            Err(Error::Storage(_) | Error::CommitOutcomeUnknown)
        ));
        assert_eq!(store.control.state().unwrap().high_water, 5000);
        if failure != Some(Failure::Commit) {
            assert_eq!(f.scan().digest(), before);
        }
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let result = store.execute_at(store.token(), &c, date()).unwrap();
        assert_eq!(
            result,
            Outcome::PinRepairDecisionRecorded {
                revision: StoreRevision::new(2).unwrap(),
                case: case_id()
            }
        );
        assert_eq!(header(&store.db).unwrap(), (2, 4));
        assert_eq!(store.control.state().unwrap().high_water, 5000);
        let original = pin_evidence::capture_in_view(
            &store.db,
            record.store(),
            StoreRevision::new(2).unwrap(),
            &[id("pin-a")],
        )
        .unwrap();
        assert_eq!(original[0].original, record.component().sources[0].original);
    }
}

#[test]
fn decision_envelope_corruption_and_missing_receipt_refuse_recovery_without_rewriting() {
    for fault in 0..10 {
        let f = fixture(0);
        let mut db = f.connection();
        let record = supported(&mut db);
        stage(&mut db, &record);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        store
            .execute_at(store.token(), &command(&record, 136, true), date())
            .unwrap();
        drop(store);
        match fault {
            0 => {
                db.execute(
                    "UPDATE pin_identity_repairs SET resolution_digest=zeroblob(32)",
                    [],
                )
                .unwrap();
            }
            1 => {
                db.execute(
                    "UPDATE pin_identity_repairs SET resolution_operation=zeroblob(16)",
                    [],
                )
                .unwrap();
            }
            2 => {
                db.execute("UPDATE pin_identity_repairs SET case_record=substr(case_record,1,length(case_record)-1)",[]).unwrap();
            }
            3 => {
                db.execute("DELETE FROM command_receipts", []).unwrap();
            }
            4 => {
                db.execute(
                    "UPDATE command_receipts SET command_digest=zeroblob(32)",
                    [],
                )
                .unwrap();
            }
            5 => {
                db.execute("UPDATE command_receipts SET committed_sequence=3", [])
                    .unwrap();
            }
            6 => {
                db.execute("UPDATE pin_identity_repairs SET status=0", [])
                    .unwrap();
            }
            7 => {
                db.execute("UPDATE pin_identity_repairs SET status=0,resolution_operation=NULL,resolution_digest=NULL,case_record=?",[record.encode()]).unwrap();
            }
            8 => {
                db.execute("DELETE FROM pin_identity_repairs", []).unwrap();
            }
            9 => {
                db.execute("INSERT INTO command_receipts SELECT zeroblob(16),command_digest,status,result_version,result,committed_revision,committed_sequence FROM command_receipts",[]).unwrap();
            }
            _ => unreachable!(),
        }
        let before = f.scan().digest();
        let state = control.state().unwrap();
        let checkpoint = control.checkpoint().unwrap();
        assert!(
            matches!(
                Store::open(&mut control, &f.path),
                Err(Error::InvalidData | Error::UnsupportedState)
            ),
            "{fault}"
        );
        assert_eq!(control.state().unwrap(), state);
        assert_eq!(control.checkpoint().unwrap(), checkpoint);
        assert_eq!(f.scan().digest(), before);
    }
}

#[test]
fn cancelled_history_and_other_cases_reserve_every_new_allocation() {
    // Keeps the settle pass off: it witnesses a host's decision on an open case (M4).
    crate::data::tests::keep_pin_repair_cases();
    for occupied in 0..3 {
        let f = fixture(0);
        let mut db = f.connection();
        let record = supported(&mut db);
        let operation = OperationId::from_bytes([138; 16]);
        let new_row = phi_core::ids::generate_local_tab_id(record.store(), operation, 0);
        let new_key = Key::new(
            phi_core::ids::generate_pin_lineage(record.store(), operation, 0)
                .as_str()
                .into(),
            wire::PinOwner::App,
        )
        .unwrap();
        if occupied == 0 {
            db.execute("INSERT INTO entity_cursors(kind,identity,server_version,comparison_version,owner_uuid,pending_tombstone,pending_delete,delete_decided_at,delete_rejections,rekey_rejections,deleted_at_ms,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(4,?,0,1,CAST('app' AS BLOB),0,0,90,0,0,100,0,0,0,0,1)",[new_key.encode()]).unwrap();
            stage(&mut db, &record);
        } else {
            let other = with_target(
                &record,
                if occupied == 1 {
                    new_row
                } else {
                    id("other-reserved-row")
                },
                if occupied == 2 {
                    new_key
                } else {
                    Key::new("other-reserved-key".into(), wire::PinOwner::App).unwrap()
                },
            );
            let mut component = other.component().clone();
            component.pins[0].allocation.candidate = 2;
            component.pins[0].allocation.members[0].id = 2;
            component.bindings[0].candidate = 2;
            let other = Record::new(
                record.store(),
                OperationId::from_bytes([10; 16]),
                record.view(),
                component,
                vec![],
            )
            .unwrap();
            let mut tx = db.transaction().unwrap();
            repairs::stage_batch(&mut tx, &[record.clone(), other]).unwrap();
            tx.commit().unwrap();
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let cursors = cursor_bytes(&store.db);
        assert!(matches!(
            store
                .execute_at(store.token(), &command(&record, 138, true), date())
                .unwrap(),
            Outcome::Rejected {
                reason: Rejection::InvalidRepairDecision,
                ..
            }
        ));
        assert_eq!(store.control.state().unwrap().high_water, 5000);
        assert_eq!(cursor_bytes(&store.db), cursors);
        assert!(
            store
                .inspect_pin_repair(store.token(), case_id())
                .unwrap()
                .unwrap()
                .decision
                .is_none()
        );
    }
}

#[test]
fn stored_decision_envelope_keeps_exact_original_bytes_and_refuses_partial_formats() {
    let f = fixture(0);
    let mut db = f.connection();
    let record = supported(&mut db);
    stage(&mut db, &record);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let mut c = command(&record, 139, true);
    c.expected_revision = Some(StoreRevision::new(1).unwrap());
    store.execute_at(store.token(), &c, date()).unwrap();
    let bytes: Vec<u8> = store
        .db
        .query_row("SELECT case_record FROM pin_identity_repairs", [], |r| {
            r.get(0)
        })
        .unwrap();
    let prefix = b"phi-pin-repair-decision-v1\0";
    assert!(bytes.starts_with(prefix));
    let original = record.encode();
    assert_eq!(
        &bytes[prefix.len()..prefix.len() + 8],
        &(original.len() as u64).to_be_bytes()
    );
    assert_eq!(
        &bytes[prefix.len() + 8..prefix.len() + 8 + original.len()],
        original
    );
    let (restored, decision) = repairs::RecordedDecision::decode(&bytes).unwrap();
    assert_eq!(restored, record);
    assert_eq!(decision.request().digest(), c.digest());
    for end in 0..bytes.len() {
        assert!(repairs::RecordedDecision::decode(&bytes[..end]).is_err());
    }
    let mut huge = bytes.clone();
    huge[prefix.len()..prefix.len() + 8].fill(255);
    assert!(repairs::RecordedDecision::decode(&huge).is_err());
    let mut trailing = bytes;
    trailing.push(0);
    assert!(repairs::RecordedDecision::decode(&trailing).is_err());
}

#[test]
fn whole_split_decision_retains_both_sources_and_persists_both_new_partner_identities() {
    let f = fixture(0);
    let mut db = f.connection();
    let old = supported(&mut db);
    add_other_pin(&db, true);
    db.execute(
        "UPDATE tab_rows SET split_partner='pin-b' WHERE local_id='pin-a'",
        [],
    )
    .unwrap();
    db.execute(
        "INSERT INTO tab_assets VALUES('pin-b',1,0,x'010203',NULL,NULL)",
        [],
    )
    .unwrap();
    let ids = [id("pin-a"), id("pin-b")];
    let keys = [
        old.component().sources[0].identity.clone(),
        Key::new("other-lineage".into(), wire::PinOwner::App).unwrap(),
    ];
    let tx = db.transaction().unwrap();
    let images = pin_evidence::capture(&tx, old.store(), old.view(), &ids).unwrap();
    tx.commit().unwrap();
    let mut candidates = Vec::new();
    let mut sources = Vec::new();
    let mut bindings = Vec::new();
    for (i, image) in images.into_iter().enumerate() {
        let (title, url): (String, String) = db
            .query_row(
                "SELECT title,url FROM tab_rows WHERE local_id=?",
                [image.row.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let signature = a::Signature::new(title, url, Some(keys[1 - i].lineage().into()));
        candidates.push(a::Candidate {
            id: i as u64 + 1,
            row: image.row.clone(),
            source_row: image.row.clone(),
            source_revision: image.revision,
            source_identity: keys[i].clone(),
            base: keys[i].clone(),
            index: i as i64,
            signature: signature.clone(),
        });
        bindings.push(c::Binding {
            candidate: i as u64 + 1,
            sources: vec![image.row.clone()],
        });
        sources.push(c::RowEvidence {
            row: image.row,
            revision: image.revision,
            identity: keys[i].clone(),
            signature,
            partner: Some(ids[1 - i].clone()),
            original: image.original,
            comparable: image.comparable,
        });
    }
    let proposals = a::plan(
        old.context(),
        &candidates,
        &[],
        &old.component().pins[0].arrivals,
    )
    .unwrap();
    let component = c::plan(&proposals, &bindings, &sources, &[])
        .unwrap()
        .remove(0);
    assert_eq!(component.pins.len(), 2);
    let record = Record::new(
        old.store(),
        old.case(),
        old.view(),
        component,
        old.evidence().to_vec(),
    )
    .unwrap();
    stage(&mut db, &record);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let mut request = command(&record, 140, true);
    let Command::RecordPinRepairDecision(d) = &mut request.command else {
        panic!()
    };
    d.choices[0].action = r::Action::KeepNew {
        partner: Some(d.choices[1].contribution.clone()),
    };
    d.choices[1].action = r::Action::Archive;
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Rejected {
            reason: Rejection::InvalidRepairDecision,
            ..
        }
    ));
    request.operation = OperationId::from_bytes([141; 16]);
    let Command::RecordPinRepairDecision(d) = &mut request.command else {
        panic!()
    };
    d.choices[1].action = r::Action::KeepNew {
        partner: Some(d.choices[0].contribution.clone()),
    };
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let decision = store
        .inspect_pin_repair(store.token(), case_id())
        .unwrap()
        .unwrap()
        .decision
        .unwrap();
    let created = decision.plan.created();
    assert_eq!(created.len(), 2);
    assert_eq!(created[0].partner.as_ref(), Some(&created[1].row));
    assert_eq!(
        created[1].partner_identity.as_ref(),
        Some(&created[0].identity)
    );
    let current = pin_evidence::capture_in_view(
        &store.db,
        record.store(),
        StoreRevision::new(2).unwrap(),
        &ids,
    )
    .unwrap();
    for (image, source) in current.iter().zip(&record.component().sources) {
        assert_eq!(image.original, source.original);
    }
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let store = Store::open(&mut control, &f.path).unwrap();
    let pending = store
        .inspect_pin_repair(store.token(), case_id())
        .unwrap()
        .unwrap();
    assert_eq!(pending.record, record);
    assert_eq!(pending.decision, Some(decision));
}

#[test]
fn decision_crash_child() {
    let Ok(path) = std::env::var("PHI_DECISION_CRASH_DATA") else {
        return;
    };
    let path = std::path::PathBuf::from(path);
    let mut db = Connection::open(&path).unwrap();
    let record = repairs::read(&db, case_id()).unwrap().unwrap().record;
    let c = command(&record, 137, true);
    if std::env::var("PHI_DECISION_CRASH_PHASE").unwrap() == "uncommitted" {
        let plan = plan(&db, &c).unwrap().unwrap().unwrap();
        let Mutation::RecordPinRepairDecision(plan) = plan.mutation else {
            panic!()
        };
        let tx = db.transaction().unwrap();
        crate::data::repairs::apply_decision(&tx, &plan, None, StoreRevision::new(2).unwrap(), 4)
            .unwrap();
        std::process::exit(71);
    }
    drop(db);
    let mut lock = locking::AccountLock::acquire(path.parent().unwrap()).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    store.execute_at(store.token(), &c, date()).unwrap();
    std::process::exit(72);
}

#[test]
fn process_exit_preserves_atomic_decision_and_stable_allocations_after_lost_ack() {
    for phase in ["uncommitted", "committed"] {
        let f = fixture(0);
        let mut db = f.connection();
        let record = supported(&mut db);
        stage(&mut db, &record);
        drop(db);
        let before = f.scan().digest();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("data::tests::pins::repairs::gates::decisions::decision_crash_child")
            .arg("--nocapture")
            .env("PHI_DECISION_CRASH_DATA", &f.path)
            .env("PHI_DECISION_CRASH_PHASE", phase)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(if phase == "committed" { 72 } else { 71 }),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        if phase == "uncommitted" {
            assert_eq!(f.scan().digest(), before);
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let existing = store
            .inspect_pin_repair(store.token(), case_id())
            .unwrap()
            .unwrap()
            .decision;
        assert_eq!(existing.is_some(), phase == "committed");
        let c = command(&record, 137, true);
        assert!(matches!(
            store.execute_at(store.token(), &c, date()).unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let after = store
            .inspect_pin_repair(store.token(), case_id())
            .unwrap()
            .unwrap()
            .decision
            .unwrap();
        if let Some(existing) = existing {
            assert_eq!(existing, after);
        }
        assert_eq!(header(&store.db).unwrap(), (2, 4));
    }
}
