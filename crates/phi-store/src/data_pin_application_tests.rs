use super::*;
use phi_core::pin_identity::resolution;

fn apply_command(record: &Record, decision: u8, operation: u8) -> Request {
    Request {
        operation: OperationId::from_bytes([operation; 16]),
        store: record.store(),
        expected_revision: None,
        command: Command::ApplyPinRepair(resolution::Apply {
            case: record.case(),
            evidence_digest: record.digest(),
            decision: OperationId::from_bytes([decision; 16]),
            generation: record.context().generation,
        }),
    }
}
fn setup() -> (Fixture, Record) {
    let f = fixture(0);
    let mut db = f.connection();
    let record = arrivals::prepare(&mut db);
    stage(&mut db, &record);
    (f, record)
}
fn decide(store: &mut Store<'_, '_>, record: &Record, keep: bool) -> Request {
    let request = decisions::command(record, 180, keep);
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    request
}

/// Wider splits (slice 4): a component holding a split of three or four
/// panes is repaired whole. Archiving the member's contribution keeps every
/// member's row and the unit; a new copy of the member (it would be a solo,
/// the decision has no member-list choice) is blocked with the existing
/// outcome and changes nothing.
#[test]
fn repair_application_keeps_a_wide_split_whole_or_is_blocked() {
    for keep in [false, true] {
        repair_application_of_a_wide_split_member(keep);
    }
}
fn repair_application_of_a_wide_split_member(keep: bool) {
    let f = fixture(0);
    let mut db = f.connection();
    for (n, member) in ["pin-b", "pin-c"].into_iter().enumerate() {
        db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,revision) SELECT ?1,3,1,'member','https://member.test/',?2,created_at,updated_at,0,'',0,0,0,CAST(?1 AS BLOB),0,0,'',0 FROM tab_rows WHERE local_id='pin-a'", params![member, n as i64 + 1]).unwrap();
    }
    db.execute_batch("BEGIN; UPDATE tab_rows SET split_anchor='pin-a',split_slot=CASE local_id WHEN 'pin-a' THEN 0 WHEN 'pin-b' THEN 1 ELSE 2 END WHERE local_id IN ('pin-a','pin-b','pin-c'); COMMIT").unwrap();
    let record = arrivals::prepare(&mut db);
    stage(&mut db, &record);
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    decide(&mut store, &record, keep);
    let revision = StoreRevision::new(header(&store.db).unwrap().0).unwrap();
    let outcome = store
        .execute_at(store.token(), &apply_command(&record, 180, 181), date())
        .unwrap();
    if keep {
        assert_eq!(
            outcome,
            Outcome::Rejected {
                revision,
                reason: Rejection::RepairApplicationBlocked
            }
        );
    } else {
        assert!(
            matches!(outcome, Outcome::PinRepairResolved { .. }),
            "{outcome:?}"
        );
    }
    let members: i64 = store
        .db
        .query_row(
            "SELECT count(*) FROM tab_rows WHERE split_anchor='pin-a'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(members, 3);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

/// Slice S3 (the coordinator's ruling D2, 2026-11-25; was
/// `cleanup_waits_for_lossless_repair_application_and_preserves_both_receipts`,
/// G7.14): an open case that the Store cannot settle (its record carries a
/// cursor context) no longer refuses the cleanup. The retirement ends it with
/// status 6, with a host decision that was recorded and not applied kept as
/// evidence (its receipt replays), every Pin row as it was, and the mount
/// after the retirement opens. A resolved case is history and stays as it is.
#[test]
fn cleanup_ends_an_open_repair_case_and_keeps_its_rows_and_receipts() {
    for state in ["open", "decided", "resolved"] {
        let (f, record) = setup();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(
            store
                .inspect_pin_repair(store.token(), record.case())
                .unwrap()
                .unwrap()
                .is_pending(),
            "the pass leaves this case open"
        );
        let decision = (state != "open").then(|| decide(&mut store, &record, true));
        let apply = apply_command(&record, 180, 181);
        let applied =
            (state == "resolved").then(|| store.execute_at(store.token(), &apply, date()).unwrap());
        let before = store
            .inspect_pin_repair(store.token(), record.case())
            .unwrap()
            .unwrap();
        crate::data::tests::cleanup_tests::prepare_confirmed(&mut store);
        let op = OperationId::from_bytes([233; 16]);
        store
            .stage_sync_cleanup(
                store.token(),
                op,
                OperationId::from_bytes([191; 16]),
                crate::data::cleanup::Mode::Reconfigure,
            )
            .unwrap();
        crate::data::tests::cleanup_tests::quiesce(&mut store, op);
        let rows = |store: &Store<'_, '_>| -> Vec<String> {
            store
                .db
                .prepare("SELECT local_id,title,url,hex(pin_lineage),split_partner,split_anchor,layout FROM tab_rows WHERE row_kind=3 ORDER BY local_id")
                .unwrap()
                .query_map([], |r| {
                    Ok(format!(
                        "{:?}",
                        (
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, Option<String>>(4)?,
                            r.get::<_, Option<String>>(5)?,
                            r.get::<_, Option<String>>(6)?,
                        )
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        let kept = rows(&store);
        assert_eq!(
            store.require_sync_cleanup_admissible(store.token()),
            Ok(()),
            "{state}"
        );
        store.retire_local_sync_metadata(store.token(), op).unwrap();
        assert_eq!(rows(&store), kept, "{state}: every row kept");
        let after = store
            .inspect_pin_repair(store.token(), record.case())
            .unwrap()
            .unwrap();
        assert!(!after.is_pending(), "{state}");
        assert_eq!(after.record, before.record, "{state}");
        assert_eq!(after.decision, before.decision, "{state}");
        if state == "resolved" {
            assert_eq!(after, before, "{state}: history stays");
            assert_eq!(
                store.execute_at(store.token(), &apply, date()).unwrap(),
                applied.unwrap()
            );
        } else {
            let end = after.ended.expect("ended by the cleanup");
            assert_eq!(end.revision.get(), header(&store.db).unwrap().0, "{state}");
        }
        if let Some(decision) = &decision {
            store.execute_at(store.token(), decision, date()).unwrap();
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .inspect_pin_repair(store.token(), record.case())
                .unwrap()
                .unwrap(),
            after,
            "{state}: the mount after the retirement opens"
        );
    }
}

#[test]
fn repair_application_atomically_merges_original_and_copies_extras_then_releases_its_gate() {
    for keep in [false, true] {
        let (f, record) = setup();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let decision_request = decide(&mut store, &record, keep);
        let old = store
            .inspect_pin_repair(store.token(), case_id())
            .unwrap()
            .unwrap();
        let ids: Vec<_> = old
            .decision
            .as_ref()
            .unwrap()
            .plan
            .created()
            .iter()
            .map(|p| p.row.clone())
            .collect();
        let request = apply_command(&record, 180, 181);
        let outcome = Outcome::PinRepairResolved {
            revision: StoreRevision::new(3).unwrap(),
            case: case_id(),
        };
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            outcome
        );
        let resolved = store
            .inspect_pin_repair(store.token(), case_id())
            .unwrap()
            .unwrap();
        assert_eq!(resolved.record, record);
        assert_eq!(resolved.decision, old.decision);
        assert_eq!(
            resolved.resolved.as_ref().unwrap().stamp,
            if keep { Some(8001) } else { None }
        );
        assert_eq!(
            store
                .preview_pin_repair_arrivals(store.token(), case_id())
                .unwrap(),
            None
        );
        let original: (String, String, Option<Vec<u8>>, i64) = store
            .db
            .query_row(
                "SELECT title,url,content_intent,revision FROM tab_rows WHERE local_id='pin-a'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            original,
            ("é".into(), "https://remote.test/".into(), None, 3)
        );
        let (version, claim): (i64, String) = store
            .db
            .query_row(
                "SELECT server_version,local_claim FROM entity_cursors WHERE kind=4",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((version, claim), (7, "pin-a".into()));
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap(),
            1 + keep as i64
        );
        if keep {
            let (url,asset,created):(String,Vec<u8>,TimestampValue)=store.db.query_row("SELECT url,(SELECT bytes FROM tab_assets WHERE tab_id=local_id AND pane=0),created_at FROM tab_rows WHERE local_id=?",[ids[0].as_str()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
            assert_eq!(url, "https://pin.test/");
            assert_eq!(asset, vec![0, 255, 1]);
            assert_eq!(created.0, LocalTimestamp::from_unix_milliseconds(100));
            assert!(
                !store
                    .db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE local_claim=?)",
                        [ids[0].as_str()],
                        |r| r.get::<_, bool>(0)
                    )
                    .unwrap()
            );
        }
        let before = f.scan().digest();
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            outcome
        );
        assert_eq!(f.scan().digest(), before);
        assert!(matches!(
            store
                .execute_at(
                    store.token(),
                    &edit(0, 182, Some("after repair"), None),
                    date()
                )
                .unwrap(),
            Outcome::Changed(_)
        ));
        assert!(matches!(
            store
                .execute_at(store.token(), &decision_request, date())
                .unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            outcome
        );
        assert_eq!(
            store
                .inspect_pin_repair(store.token(), case_id())
                .unwrap()
                .unwrap()
                .resolved,
            resolved.resolved
        );
        let mut another = request.clone();
        another.operation = OperationId::from_bytes([183; 16]);
        assert!(matches!(
            store.execute_at(store.token(), &another, date()).unwrap(),
            Outcome::Rejected {
                reason: Rejection::RepairAlreadyResolved,
                ..
            }
        ));
        if keep {
            let mut delete = edit(0, 184, None, None);
            delete.command = Command::DeletePin(phi_core::pins::Delete {
                only_this_pane: false,
                id: ids[0].clone(),
                owner: Owner::App,
                scope_generation: Generation::new(4).unwrap(),
            });
            assert!(matches!(
                store.execute_at(store.token(), &delete, date()).unwrap(),
                Outcome::Changed(_)
            ));
            assert_eq!(
                store.execute_at(store.token(), &request, date()).unwrap(),
                outcome
            );
            drop(store);
            drop(control);
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(
                store
                    .inspect_pin_repair(store.token(), case_id())
                    .unwrap()
                    .unwrap()
                    .resolved,
                resolved.resolved
            );
        }
    }
}

#[test]
fn every_application_boundary_rolls_back_the_case_rows_assets_cursors_and_receipt() {
    for fault in [
        Failure::Reservation,
        Failure::PinRow(0),
        Failure::Asset(0),
        Failure::PinRow(2),
        Failure::PinCursor(0),
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
    ] {
        let (f, record) = setup();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        decide(&mut store, &record, true);
        let before = f.scan().digest();
        let request = apply_command(&record, 180, 181);
        store.failure = Some(fault);
        assert!(
            store.execute_at(store.token(), &request, date()).is_err(),
            "{fault:?}"
        );
        assert_eq!(f.scan().digest(), before, "{fault:?}");
        assert!(
            store
                .receipt(store.token(), request.operation)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .inspect_pin_repair(store.token(), case_id())
                .unwrap()
                .unwrap()
                .resolved
                .is_none()
        );
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::PinRepairResolved { .. }
        ));
    }
}

#[test]
fn sqlite_completion_abort_and_lost_commit_ack_have_distinct_durable_results() {
    for lost_ack in [false, true] {
        let (f, record) = setup();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        decide(&mut store, &record, true);
        let before = f.scan().digest();
        let request = apply_command(&record, 180, 181);
        if lost_ack {
            store.failure = Some(Failure::Commit);
        } else {
            store.db.execute_batch("CREATE TEMP TRIGGER reject_resolution BEFORE UPDATE OF status ON pin_identity_repairs WHEN NEW.status=2 BEGIN SELECT RAISE(ABORT,'synthetic resolution failure'); END;").unwrap();
        }
        let result = store.execute_at(store.token(), &request, date());
        if lost_ack {
            assert_eq!(result, Err(Error::CommitOutcomeUnknown));
        } else {
            assert!(result.is_err());
            assert_eq!(f.scan().digest(), before);
        }
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .inspect_pin_repair(store.token(), case_id())
                .unwrap()
                .unwrap()
                .resolved
                .is_some(),
            lost_ack
        );
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::PinRepairResolved { .. }
        ));
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap(),
            2
        );
    }
}

#[test]
fn missing_or_stale_decisions_and_unresolved_arrivals_cannot_complete_a_repair() {
    for schedule in 0..7 {
        let (f, mut record) = setup();
        if schedule == 4 || schedule == 5 {
            let db = f.connection();
            if schedule == 4 {
                db.execute(
                    "UPDATE entity_cursors SET server_version=0,server_id=NULL WHERE kind=4",
                    [],
                )
                .unwrap();
            } else {
                db.execute(
                    "UPDATE entity_cursors SET server_id='unproven association' WHERE kind=4",
                    [],
                )
                .unwrap();
            }
        }
        if schedule == 6 {
            let mut db = f.connection();
            db.execute("DELETE FROM pin_identity_repairs", []).unwrap();
            db.execute(
                "UPDATE store_meta SET view_revision=0,storage_commit_sequence=2",
                [],
            )
            .unwrap();
            record = with_target(
                &record,
                id("staged-profile"),
                Key::new("target".into(), wire::PinOwner::Profile("unmapped".into())).unwrap(),
            );
            stage(&mut db, &record);
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if schedule != 0 {
            decide(&mut store, &record, true);
        }
        let mut request = apply_command(&record, 180, 181);
        let Command::ApplyPinRepair(a) = &mut request.command else {
            panic!()
        };
        match schedule {
            1 => a.evidence_digest[0] ^= 1,
            2 => a.decision = OperationId::from_bytes([1; 16]),
            3 => a.generation = Generation::new(5).unwrap(),
            _ => {}
        }
        let expected = match schedule {
            0 => Rejection::RepairDecisionRequired,
            1..=3 => Rejection::StaleRepairEvidence,
            _ => Rejection::RepairApplicationBlocked,
        };
        let before = store.inspect_pin_repair(store.token(), case_id()).unwrap();
        let clock = store.control.state().unwrap().high_water;
        assert!(
            matches!(store.execute_at(store.token(),&request,date()).unwrap(),Outcome::Rejected {reason,..} if reason==expected),
            "schedule {schedule}"
        );
        assert_eq!(
            store.inspect_pin_repair(store.token(), case_id()).unwrap(),
            before
        );
        assert_eq!(store.control.state().unwrap().high_water, clock);
        expect_repair(&mut store, &edit(0, 182, Some("blocked"), None));
    }
}

#[test]
fn another_case_cannot_take_a_recorded_new_identity_before_application() {
    let (f, record) = setup();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    decide(&mut store, &record, true);
    let pending = store
        .inspect_pin_repair(store.token(), case_id())
        .unwrap()
        .unwrap();
    let new = &pending.decision.as_ref().unwrap().plan.created()[0];
    let target = with_target(&record, new.row.clone(), new.identity.clone());
    let other = Record::new(
        record.store(),
        OperationId::from_bytes([90; 16]),
        StoreRevision::new(2).unwrap(),
        target.component().clone(),
        vec![],
    )
    .unwrap();
    stage(&mut store.db, &other);
    let request = apply_command(&record, 180, 181);
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Rejected {
            reason: Rejection::RepairApplicationBlocked,
            ..
        }
    ));
    assert!(
        store
            .inspect_pin_repair(store.token(), case_id())
            .unwrap()
            .unwrap()
            .resolved
            .is_none()
    );
    assert!(
        store
            .inspect_pin_repair(store.token(), other.case())
            .unwrap()
            .unwrap()
            .resolved
            .is_none()
    );
}

#[test]
fn completion_envelope_and_both_receipts_remain_required_after_resolution() {
    for corruption in 0..8 {
        let (f, record) = setup();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        decide(&mut store, &record, true);
        let request = apply_command(&record, 180, 181);
        store.execute_at(store.token(), &request, date()).unwrap();
        let saved = store
            .inspect_pin_repair(store.token(), case_id())
            .unwrap()
            .unwrap();
        drop(store);
        drop(control);
        let db = f.connection();
        match corruption {
            0 => {
                db.execute(
                    "DELETE FROM command_receipts WHERE operation_uuid=?",
                    [request.operation.as_bytes().as_slice()],
                )
                .unwrap();
            }
            1 => {
                db.execute(
                    "DELETE FROM command_receipts WHERE operation_uuid=?",
                    [OperationId::from_bytes([180; 16]).as_bytes().as_slice()],
                )
                .unwrap();
            }
            2 => {
                db.execute(
                    "UPDATE pin_identity_repairs SET resolution_digest=zeroblob(32)",
                    [],
                )
                .unwrap();
            }
            3 => {
                db.execute(
                    "UPDATE pin_identity_repairs SET resolution_operation=zeroblob(16)",
                    [],
                )
                .unwrap();
            }
            4 => {
                let d = saved.decision.as_ref().unwrap();
                let bytes = d.encode(&record);
                db.execute("UPDATE pin_identity_repairs SET status=1,case_record=?,resolution_digest=?,resolution_operation=?",params![bytes,Sha256::digest(d.encode(&record)).as_slice(),d.plan.operation().as_bytes().as_slice()]).unwrap();
            }
            5 => {
                db.execute("DELETE FROM pin_identity_repairs", []).unwrap();
            }
            6 => {
                db.execute("UPDATE command_receipts SET committed_sequence=committed_sequence-1 WHERE operation_uuid=?",[request.operation.as_bytes().as_slice()]).unwrap();
            }
            _ => {
                db.execute("UPDATE command_receipts SET command_digest=zeroblob(32) WHERE operation_uuid=?",[request.operation.as_bytes().as_slice()]).unwrap();
            }
        }
        let before = f.scan().digest();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let state = control.state().unwrap();
        assert!(
            Store::open(&mut control, &f.path).is_err(),
            "corruption {corruption}"
        );
        assert_eq!(control.state().unwrap(), state);
        assert_eq!(f.scan().digest(), before);
    }
}

#[test]
fn resolution_codec_keeps_nested_originals_and_rejects_truncation_and_trailing_data() {
    let (f, record) = setup();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    decide(&mut store, &record, true);
    store
        .execute_at(store.token(), &apply_command(&record, 180, 181), date())
        .unwrap();
    let saved = store
        .inspect_pin_repair(store.token(), case_id())
        .unwrap()
        .unwrap();
    let resolved = saved.resolved.as_ref().unwrap();
    let decision = saved.decision.as_ref().unwrap();
    let bytes = resolved.encode(&record, decision);
    assert_eq!(
        crate::pin_repairs::Resolved::decode(&bytes).unwrap(),
        (record.clone(), decision.clone(), resolved.clone())
    );
    let prefix = b"phi-pin-repair-resolved-v1\0";
    assert!(bytes.starts_with(prefix));
    let nested = decision.encode(&record);
    assert_eq!(
        &bytes[prefix.len()..prefix.len() + 8],
        &(nested.len() as u64).to_be_bytes()
    );
    assert_eq!(
        &bytes[prefix.len() + 8..prefix.len() + 8 + nested.len()],
        nested
    );
    for end in 0..bytes.len() {
        assert!(
            crate::pin_repairs::Resolved::decode(&bytes[..end]).is_err(),
            "prefix {end}"
        );
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(crate::pin_repairs::Resolved::decode(&trailing).is_err());
    let mut bad = resolved.clone();
    bad.arrivals[0].reconciled = bad.arrivals[0].projected.clone();
    assert!(crate::pin_repairs::Resolved::decode(&bad.encode(&record, decision)).is_err());
    let mut bad = resolved.clone();
    bad.arrivals[0].row = id("another row");
    assert!(crate::pin_repairs::Resolved::decode(&bad.encode(&record, decision)).is_err());
}

#[test]
fn application_crash_child() {
    let Ok(path) = std::env::var("PHI_APPLICATION_CRASH_DATA") else {
        return;
    };
    let path = std::path::PathBuf::from(path);
    let mut lock = locking::AccountLock::acquire(path.parent().unwrap()).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let record = store
        .inspect_pin_repair(store.token(), case_id())
        .unwrap()
        .unwrap()
        .record;
    let request = apply_command(&record, 180, 181);
    if std::env::var("PHI_APPLICATION_CRASH_PHASE").unwrap() == "uncommitted" {
        let planned = plan(&store.db, &request).unwrap().unwrap().unwrap();
        let stamp = planned
            .overwritten
            .map(|floor| store.control.reserve(1123, floor).unwrap());
        let Mutation::ApplyPinRepair(plan) = planned.mutation else {
            panic!()
        };
        let revision = StoreRevision::new(3).unwrap();
        let tx = store.db.transaction().unwrap();
        crate::data::pins::apply_repair(&tx, &plan, stamp, date(), revision, |_| Ok(())).unwrap();
        tx.execute(
            "UPDATE store_meta SET view_revision=3,storage_commit_sequence=5",
            [],
        )
        .unwrap();
        crate::data::pins::finish_repair(&tx, &plan, &request, stamp, revision, 5).unwrap();
        let outcome = Outcome::PinRepairResolved {
            revision,
            case: case_id(),
        };
        tx.execute(
            "INSERT INTO command_receipts VALUES(?,?,1,1,?,3,5)",
            params![
                request.operation.as_bytes().as_slice(),
                request.digest().as_slice(),
                outcome.encode()
            ],
        )
        .unwrap();
        std::process::exit(71);
    }
    store.execute_at(store.token(), &request, date()).unwrap();
    std::process::exit(72);
}

#[test]
fn process_exit_before_commit_or_before_ack_cannot_leave_half_applied_repairs() {
    for phase in ["uncommitted", "committed"] {
        let (f, record) = setup();
        {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            decide(&mut store, &record, true);
        }
        let before = f.scan().digest();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "data::tests::pins::repairs::gates::application::application_crash_child",
                "--nocapture",
            ])
            .env("PHI_APPLICATION_CRASH_DATA", &f.path)
            .env("PHI_APPLICATION_CRASH_PHASE", phase)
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
            .resolved;
        assert_eq!(existing.is_some(), phase == "committed");
        assert!(matches!(
            store
                .execute_at(store.token(), &apply_command(&record, 180, 181), date())
                .unwrap(),
            Outcome::PinRepairResolved { .. }
        ));
        if let Some(existing) = existing {
            assert_eq!(
                store
                    .inspect_pin_repair(store.token(), case_id())
                    .unwrap()
                    .unwrap()
                    .resolved,
                Some(existing)
            );
        }
        assert_eq!(header(&store.db).unwrap(), (3, 5));
    }
}

#[test]
fn whole_split_application_preserves_original_pair_and_materializes_complete_new_pair() {
    // Keeps the settle pass off: it witnesses a host's application of a decided case (M4).
    crate::data::tests::keep_pin_repair_cases();
    for keep in [false, true] {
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
        let proposals = a::plan(old.context(), &candidates, &[], &[]).unwrap();
        let mut component = c::plan(&proposals, &bindings, &sources, &[])
            .unwrap()
            .remove(0);
        // Synthetic retained ambiguity with no remote bytes left to process.
        component.reasons.insert(c::Reason::LocalFieldsDiffer);
        let record = Record::new(old.store(), old.case(), old.view(), component, vec![]).unwrap();
        stage(&mut db, &record);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let mut command = decisions::command(&record, 180, keep);
        if keep {
            let Command::RecordPinRepairDecision(d) = &mut command.command else {
                panic!()
            };
            d.choices[0].action = resolution::Action::KeepNew {
                partner: Some(d.choices[1].contribution.clone()),
            };
            d.choices[1].action = resolution::Action::KeepNew {
                partner: Some(d.choices[0].contribution.clone()),
            };
        }
        store.execute_at(store.token(), &command, date()).unwrap();
        store
            .execute_at(store.token(), &apply_command(&record, 180, 181), date())
            .unwrap();
        let saved = store
            .inspect_pin_repair(store.token(), case_id())
            .unwrap()
            .unwrap();
        assert!(saved.resolved.is_some());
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
        for i in 0..2 {
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT split_partner FROM tab_rows WHERE local_id=?",
                        [ids[i].as_str()],
                        |r| r.get::<_, String>(0)
                    )
                    .unwrap(),
                ids[1 - i].as_str()
            );
            if keep {
                let created = saved.decision.as_ref().unwrap().plan.created();
                let (partner, lineage): (String, Vec<u8>) = store
                    .db
                    .query_row(
                        "SELECT split_partner,pin_lineage FROM tab_rows WHERE local_id=?",
                        [created[i].row.as_str()],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .unwrap();
                assert_eq!(partner, created[1 - i].row.as_str());
                assert_eq!(lineage, created[i].identity.lineage().as_bytes());
                let assets: Vec<Vec<u8>> = store
                    .db
                    .prepare("SELECT bytes FROM tab_assets WHERE tab_id=? ORDER BY pane")
                    .unwrap()
                    .query_map([created[i].row.as_str()], |r| r.get(0))
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                assert_eq!(
                    assets,
                    vec![if i == 0 {
                        vec![0, 255, 1]
                    } else {
                        vec![1, 2, 3]
                    }]
                );
            }
        }
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.inspect_pin_repair(store.token(), case_id()).unwrap(),
            Some(saved)
        );
    }
}
