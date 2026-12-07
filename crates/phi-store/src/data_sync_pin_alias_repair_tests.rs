//! Actual alias arrivals retain exact wire identities and require explicit repair.
use super::*;

#[test]
fn actual_alias_repair_keeps_original_spelling_and_supports_later_sync_and_delete() {
    for (local, remote, keep, retained_seed) in [
        ("é", "e\u{301}", true, false),
        ("ǆ", "ǅ", true, false),
        ("é", "e\u{301}", false, true),
        ("ǆ", "ǅ", false, true),
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(&mut store, &private, &proof, &[]);
        claim_tests::settle_empty(&mut store, &h, &private);
        let row = claim_tests::create(&mut store, 1, false, 230).remove(0);
        store
            .commit_lifecycle(|db| {
                db.execute(
                    "UPDATE tab_rows SET pin_lineage=? WHERE local_id=?",
                    params![local.as_bytes(), row.as_str()],
                )?;
                if retained_seed {
                    let mut entity = PhiEntity::decode(&pin(local, "", "V", 1)).unwrap();
                    entity.unknown = vec![0xa0, 6, 88];
                    let Some(EntityKind::PinTab(p)) = &mut entity.kind else {
                        panic!()
                    };
                    p.unknown = vec![0xa0, 6, 89];
                    let seed = phi_core::pin_identity::Seed::new(entity.encode()).unwrap();
                    db.execute(
                        "UPDATE tab_rows SET pin_projection_seed=? WHERE local_id=?",
                        params![crate::values::PinSeedValue(seed), row.as_str()],
                    )?;
                }
                db.execute(
                    "INSERT INTO tab_assets VALUES(?,0,0,x'00ff0102',NULL,NULL)",
                    [row.as_str()],
                )?;
                Ok(())
            })
            .unwrap();
        let original_key = identity(&store, &row);
        let original = crate::pin_evidence::capture_in_view(
            &store.db,
            store.token().store,
            StoreRevision::new(header(&store.db).unwrap().0).unwrap(),
            std::slice::from_ref(&row),
        )
        .unwrap()
        .remove(0);
        let raw = pin(remote, "", "V", 1_000_000_000);
        let actual = arrival(1, &raw);
        drain(&mut store, &private, &proof, std::slice::from_ref(&actual));
        let cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
        assert_eq!(
            cases.len(),
            1,
            "an actual alias requires complete retained repair evidence"
        );
        let record = &cases[0].record;
        assert_eq!(record.component().sources[0].original, original.original);
        assert_eq!(record.component().sources[0].identity, original_key);
        let retained = record
            .component()
            .pins
            .iter()
            .flat_map(|p| &p.arrivals)
            .find(|a| a.key.lineage() == remote)
            .unwrap();
        assert_ne!(retained.key, original_key);
        assert!(record.evidence().iter().any(|e| e.kind
            == crate::pin_repairs::EvidenceKind::IncomingPayload
            && e.bytes == raw));
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap(),
            1
        );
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
        assert!(record.encode().starts_with(b"phi-pin-repair-v2\0"));
        let choice = decision(record, keep);
        assert!(matches!(
            store.execute_at(store.token(), &choice, date()).unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let apply = application(record);
        let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(outcome, Outcome::PinRepairResolved { .. }));
        let key: Vec<u8> = store
            .db
            .query_row(
                "SELECT identity FROM entity_cursors WHERE kind=4 AND local_claim=?",
                [row.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(Key::decode(&key).unwrap(), retained.key);
        // Exact original local spelling and physical ID survive; the explicitly
        // admitted remote association keeps its own exact wire tuple.
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT pin_lineage FROM tab_rows WHERE local_id=?",
                    [row.as_str()],
                    |r| r.get::<_, Vec<u8>>(0)
                )
                .unwrap(),
            local.as_bytes()
        );
        let saved = store
            .inspect_pin_repair(store.token(), record.case())
            .unwrap()
            .unwrap();
        assert_eq!(&saved.record, record);
        if retained_seed {
            let projected = PhiEntity::decode(
                saved.resolved.as_ref().unwrap().arrivals[0]
                    .projected
                    .as_ref()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(projected.unknown, [0xa0, 6, 88]);
            let Some(EntityKind::PinTab(p)) = &projected.kind else {
                panic!()
            };
            assert_eq!(p.unknown, [0xa0, 6, 89]);
        }
        if keep {
            let copied = &saved.decision.as_ref().unwrap().plan.created()[0].row;
            assert_ne!(copied, &row);
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT bytes FROM tab_assets WHERE tab_id=? AND pane=0",
                        [copied.as_str()],
                        |r| r.get::<_, Vec<u8>>(0)
                    )
                    .unwrap(),
                [0, 255, 1, 2]
            );
        } else {
            assert!(saved.decision.as_ref().unwrap().plan.created().is_empty());
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            outcome
        );
        assert_eq!(
            store
                .inspect_pin_repair(store.token(), record.case())
                .unwrap()
                .unwrap(),
            saved
        );
        let proof = fresh(&mut store, &private);
        let h = drain(&mut store, &private, &proof, &[arrival(2, &raw)]);
        let (version, spelling): (i64, Vec<u8>) = store.db.query_row(
            "SELECT c.server_version,t.pin_lineage FROM entity_cursors c JOIN tab_rows t ON c.local_claim=t.local_id WHERE c.kind=4 AND c.identity=?",
            [retained.key.encode()], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!((version, spelling), (2, local.as_bytes().to_vec()));
        let edit = Request {
            store: store.token().store,
            operation: OperationId::from_bytes([242; 16]),
            expected_revision: None,
            command: Command::EditPin(phi_core::pins::Edit {
                id: row.clone(),
                owner: phi_core::pins::Owner::App,
                scope_generation: phi_core::ids::Generation::new(0).unwrap(),
                title: Some("edited after alias repair".into()),
                url: None,
            }),
        };
        let result = store.execute_at(store.token(), &edit, date()).unwrap();
        assert!(!matches!(result, Outcome::Rejected { .. }), "{result:?}");
        let (attempt, journal) = issue(&mut store, &h, &private, 211);
        assert!(
            journal
                .artifact
                .record()
                .entries
                .iter()
                .any(|e| e.snapshot.key.identity == retained.key.encode())
        );
        complete(&mut store, attempt, &journal, 3, 1).unwrap();
        let delete = Request {
            store: store.token().store,
            operation: OperationId::from_bytes([243; 16]),
            expected_revision: None,
            command: Command::DeletePin(phi_core::pins::Delete {
                only_this_pane: false,
                id: row.clone(),
                owner: phi_core::pins::Owner::App,
                scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            }),
        };
        assert!(matches!(
            store.execute_at(store.token(), &delete, date()).unwrap(),
            Outcome::Changed(_)
        ));
        let h = drain(&mut store, &private, &proof, &[]);
        let (attempt, journal) = issue(&mut store, &h, &private, 212);
        assert!(
            journal
                .artifact
                .record()
                .entries
                .iter()
                .any(|e| e.snapshot.key.identity == retained.key.encode())
        );
        complete(&mut store, attempt, &journal, 4, 1).unwrap();
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

pub(super) fn stage_alias(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> crate::pin_repairs::Record {
    app_scope(store);
    let h = drain(store, private, proof, &[]);
    claim_tests::settle_empty(store, &h, private);
    let row = claim_tests::create(store, 1, false, 230).remove(0);
    store
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE tab_rows SET pin_lineage=? WHERE local_id=?",
                params!["é".as_bytes(), row.as_str()],
            )?;
            db.execute(
                "INSERT INTO tab_assets VALUES(?,0,0,x'00ff0102',NULL,NULL)",
                [row.as_str()],
            )?;
            Ok(())
        })
        .unwrap();
    drain(
        store,
        private,
        proof,
        &[arrival(1, &pin("e\u{301}", "", "V", 1_000_000_000))],
    );
    let mut cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
    assert_eq!(cases.len(), 1);
    cases.remove(0).record
}

#[test]
fn alias_repair_preserves_all_evidence_across_write_failures_and_lost_commit_reply() {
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
        let record = stage_alias(&mut store, &private, &proof);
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
        let pending = store
            .inspect_pin_repair(store.token(), record.case())
            .unwrap()
            .unwrap();
        assert_eq!(pending.record, record);
        assert_eq!(pending.resolved.is_some(), committed);
        if !committed {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        let outcome = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(matches!(outcome, Outcome::PinRepairResolved { .. }));
        let after = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            outcome
        );
        assert_eq!(f.scan(), after);
    }
}

#[test]
fn alias_repair_refuses_ambiguous_sources_arrivals_and_different_owner_kinds() {
    for scenario in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(&mut store, &private, &proof, &[]);
        claim_tests::settle_empty(&mut store, &h, &private);
        let rows = claim_tests::create(&mut store, if scenario == 0 { 2 } else { 1 }, false, 230);
        store
            .commit_lifecycle(|db| {
                for (row, lineage) in rows.iter().zip(["é", "e\u{301}"]) {
                    db.execute(
                        "UPDATE tab_rows SET pin_lineage=? WHERE local_id=?",
                        params![lineage.as_bytes(), row.as_str()],
                    )?;
                }
                Ok(())
            })
            .unwrap();
        let mut entity = PhiEntity::decode(&pin("e\u{301}", "", "V", 1_000_000_000)).unwrap();
        if scenario == 1 {
            let Some(EntityKind::PinTab(p)) = &mut entity.kind else {
                panic!()
            };
            p.owner = PinOwner::Profile("app".into());
        }
        let mut input = vec![arrival(1, &entity.encode())];
        if scenario == 2 {
            input.push(arrival(1, &pin("é", "", "W", 1_000_000_000)));
        }
        drain(&mut store, &private, &proof, &input);
        let cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
        assert_eq!(cases.len(), 1, "scenario {scenario}");
        let record = &cases[0].record;
        assert_eq!(record.component().sources.len(), rows.len());
        assert!(matches!(
            store
                .execute_at(store.token(), &decision(record, true), date())
                .unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let before = crate::pin_evidence::capture_in_view(
            &store.db,
            store.token().store,
            StoreRevision::new(header(&store.db).unwrap().0).unwrap(),
            &rows,
        )
        .unwrap();
        let result = store
            .execute_at(store.token(), &application(record), date())
            .unwrap();
        assert!(
            matches!(
                result,
                Outcome::Rejected {
                    reason: Rejection::RepairApplicationBlocked,
                    ..
                }
            ),
            "scenario {scenario}: {result:?}"
        );
        assert_eq!(
            crate::pin_evidence::capture_in_view(
                &store.db,
                store.token().store,
                StoreRevision::new(header(&store.db).unwrap().0).unwrap(),
                &rows
            )
            .unwrap(),
            before
        );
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
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let pending = store
            .inspect_pin_repair(store.token(), record.case())
            .unwrap()
            .unwrap();
        assert!(pending.is_pending());
        assert_eq!(&pending.record, record);
    }
}

#[test]
fn alias_repair_newer_page_replaces_the_choice_and_keeps_exact_original_history() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let original = stage_alias(&mut store, &private, &proof);
    let old_choice = decision(&original, true);
    let receipt = store
        .execute_at(store.token(), &old_choice, date())
        .unwrap();
    assert!(matches!(receipt, Outcome::PinRepairDecisionRecorded { .. }));
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(2, &pin("e\u{301}", "", "W", 1_000_000_100))],
    );
    let cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
    assert_eq!(cases.len(), 2);
    let current = cases.iter().find(|p| p.is_pending()).unwrap();
    assert!(current.decision.is_none());
    assert_eq!(
        current.record.component().sources,
        original.component().sources
    );
    let old = cases
        .iter()
        .find(|p| p.record.case() == original.case())
        .unwrap();
    assert_eq!(old.record, original);
    assert_eq!(
        old.superseded.as_ref().unwrap().successor,
        current.record.case()
    );
    let mut choice = decision(&current.record, false);
    choice.operation = OperationId::from_bytes([242; 16]);
    assert!(matches!(
        store.execute_at(store.token(), &choice, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let mut apply = application(&current.record);
    apply.operation = OperationId::from_bytes([243; 16]);
    let Command::ApplyPinRepair(command) = &mut apply.command else {
        panic!()
    };
    command.decision = choice.operation;
    let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(outcome, Outcome::PinRepairResolved { .. }));
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .execute_at(store.token(), &old_choice, date())
            .unwrap(),
        receipt
    );
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        outcome
    );
    assert_eq!(
        store
            .inspect_pin_repair(store.token(), original.case())
            .unwrap()
            .unwrap(),
        *old
    );
}

pub(super) fn stage_alias_split(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    local_wins: bool,
) -> (Vec<LocalTabId>, Vec<Vec<u8>>, crate::pin_repairs::Record) {
    app_scope(store);
    let h = drain(store, private, proof, &[]);
    claim_tests::settle_empty(store, &h, private);
    let rows = claim_tests::create(store, 2, true, 230);
    let lineages = ["é", "à"];
    let remote = ["e\u{301}", "a\u{300}"];
    store
        .commit_lifecycle(|db| {
            for (i, row) in rows.iter().enumerate() {
                let old: crate::values::ContentIntentValue = db.query_row(
                    "SELECT content_intent FROM tab_rows WHERE local_id=?",
                    [row.as_str()],
                    |r| r.get(0),
                )?;
                let mut next = phi_core::local_intent::Intents::default();
                for (field, value) in old.0.iter() {
                    let text = if field == phi_core::local_intent::Field::SplitPartner {
                        lineages[1 - i]
                    } else {
                        value.str()
                    };
                    next.edit(field, text.into(), value.updated_at_ms, None)
                        .unwrap();
                }
                db.execute(
                    "UPDATE tab_rows SET pin_lineage=?,content_intent=? WHERE local_id=?",
                    params![
                        lineages[i].as_bytes(),
                        crate::values::ContentIntentValue(next),
                        row.as_str()
                    ],
                )?;
                db.execute(
                    "INSERT INTO tab_assets VALUES(?,0,0,?,NULL,NULL)",
                    params![row.as_str(), vec![i as u8, 255, 0]],
                )?;
            }
            Ok(())
        })
        .unwrap();
    let raw: Vec<_> = (0..2)
        .map(|i| {
            pin(
                remote[i],
                remote[1 - i],
                if i == 0 { "V" } else { "W" },
                if local_wins { 1 } else { 1_000_000_000 },
            )
        })
        .collect();
    let input: Vec<_> = raw.iter().map(|r| arrival(1, r)).collect();
    drain(store, private, proof, &input);
    let mut cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
    assert_eq!(cases.len(), 1);
    assert_eq!(cases[0].record.component().sources.len(), 2);
    (rows, raw, cases.remove(0).record)
}

#[test]
fn alias_split_repair_preserves_whole_pair_with_local_or_remote_link_winners() {
    for local_wins in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (rows, raw, record) = stage_alias_split(&mut store, &private, &proof, local_wins);
        let record = &record;
        let lineages = ["é", "à"];
        assert!(matches!(
            store
                .execute_at(store.token(), &decision(record, true), date())
                .unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let outcome = store
            .execute_at(store.token(), &application(record), date())
            .unwrap();
        assert!(
            matches!(outcome, Outcome::PinRepairResolved { .. }),
            "local_wins={local_wins}: {outcome:?}"
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let input: Vec<_> = raw
            .iter()
            .map(|r| {
                let mut next = PhiEntity::decode(r).unwrap();
                let Some(EntityKind::PinTab(pin)) = &mut next.kind else {
                    panic!()
                };
                pin.title = Some(SettingValue::string("next remote edit", 1_000_000_100));
                arrival(2, &next.encode())
            })
            .collect();
        drain(&mut store, &private, &proof, &input);
        for (i, row) in rows.iter().enumerate() {
            let saved: (Vec<u8>, String, i64) = store.db.query_row("SELECT t.pin_lineage,t.split_partner,c.server_version FROM tab_rows t JOIN entity_cursors c ON c.kind=4 AND c.local_claim=t.local_id WHERE t.local_id=?", [row.as_str()], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
            assert_eq!(
                saved,
                (
                    lineages[i].as_bytes().to_vec(),
                    rows[1 - i].as_str().into(),
                    2
                )
            );
        }
    }
}

#[test]
fn alias_split_repair_rolls_back_or_recovers_the_complete_pair_at_every_application_hook() {
    // Two copy rows/assets, four final rows, two cursor/raw pairs and four
    // outer transaction hooks, followed by successful application.
    for mode in 0..17 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (rows, _, record) = stage_alias_split(&mut store, &private, &proof, true);
        assert!(matches!(
            store
                .execute_at(store.token(), &decision(&record, true), date())
                .unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let pending = store
            .inspect_pin_repair(store.token(), record.case())
            .unwrap()
            .unwrap();
        let created = pending.decision.as_ref().unwrap().plan.created();
        let mut ids: Vec<_> = rows
            .iter()
            .cloned()
            .chain(created.iter().map(|p| p.row.clone()))
            .collect();
        ids.sort();
        let mut hooks = Vec::new();
        for (index, id) in ids.iter().enumerate() {
            if created.iter().any(|p| &p.row == id) {
                hooks.extend([Failure::PinRow(index), Failure::Asset(index)]);
            }
        }
        hooks.extend((0..4).map(|i| Failure::PinRow(i + 4)));
        for i in 0..2 {
            hooks.extend([Failure::PinCursor(i), Failure::PinArrival(i)]);
        }
        hooks.extend([
            Failure::Row,
            Failure::Sequence,
            Failure::Receipt,
            Failure::Commit,
        ]);
        assert_eq!(hooks.len(), 16);
        let failure = hooks.get(mode).copied();
        let before = f.scan();
        store.failure = failure;
        let apply = application(&record);
        let result = store.execute_at(store.token(), &apply, date());
        assert_eq!(
            result.is_err(),
            failure.is_some(),
            "mode={mode}, {failure:?}: {result:?}"
        );
        if failure == Some(Failure::Commit) {
            assert_eq!(result, Err(Error::CommitOutcomeUnknown));
        }
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let saved = store
            .inspect_pin_repair(store.token(), record.case())
            .unwrap()
            .unwrap();
        assert_eq!(saved.record, record);
        let committed = failure.is_none() || failure == Some(Failure::Commit);
        assert_eq!(saved.resolved.is_some(), committed);
        if !committed {
            assert_eq!(f.scan(), before);
        }
        let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(outcome, Outcome::PinRepairResolved { .. }));
        let assets: Vec<(Vec<u8>, i64)> = store
            .db
            .prepare("SELECT bytes,count(*) FROM tab_assets GROUP BY bytes ORDER BY bytes")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(assets, vec![(vec![0, 255, 0], 2), (vec![1, 255, 0], 2)]);
        let after = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            outcome
        );
        assert_eq!(f.scan(), after);
    }
}

#[test]
fn alias_split_repair_keeps_the_exact_waiting_reference_through_peer_death_and_revival() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (rows, _, record) = stage_alias_split(&mut store, &private, &proof, true);
    assert!(matches!(
        store
            .execute_at(store.token(), &decision(&record, false), date())
            .unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    assert!(matches!(
        store
            .execute_at(store.token(), &application(&record), date())
            .unwrap(),
        Outcome::PinRepairResolved { .. }
    ));
    let h = drain(&mut store, &private, &proof, &[]);
    let (attempt, journal) = issue(&mut store, &h, &private, 210);
    assert_eq!(journal.artifact.record().entries.len(), 2);
    complete(&mut store, attempt, &journal, 2, 1).unwrap();
    edit(&mut store, "a\u{300}", 242);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[deletion_tests::death("e\u{301}", 3)],
    );
    assert!(
        !store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                [rows[0].as_str()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    assert!(
        store
            .db
            .query_row(
                "SELECT split_partner IS NULL AND layout IS NULL FROM tab_rows WHERE local_id=?",
                [rows[1].as_str()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    let survivor = Key::new("a\u{300}".into(), PinOwner::App).unwrap();
    let waiting: Vec<u8> = store
        .db
        .query_row(
            "SELECT pending_partner_lineage FROM entity_cursors WHERE kind=4 AND identity=?",
            [survivor.encode()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(waiting, "é".as_bytes());
    let (attempt, journal) = issue(&mut store, &h, &private, 211);
    assert_eq!(journal.artifact.record().entries.len(), 1);
    let sent = PhiEntity::decode(
        journal.artifact.record().entries[0]
            .snapshot
            .projection
            .as_ref()
            .unwrap(),
    )
    .unwrap();
    let Some(EntityKind::PinTab(sent_pin)) = sent.kind else {
        panic!()
    };
    assert_eq!(value(&sent_pin.split_partner_uuid).str(), "é");
    assert_eq!(value(&sent_pin.title).str(), "Accepted local title 242");
    complete(&mut store, attempt, &journal, 3, 1).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(4, &pin("e\u{301}", "a\u{300}", "V", 1_000_000_000))],
    );
    let peer: String = store
        .db
        .query_row(
            "SELECT local_claim FROM entity_cursors WHERE kind=4 AND identity=?",
            [Key::new("e\u{301}".into(), PinOwner::App).unwrap().encode()],
            |r| r.get(0),
        )
        .unwrap();
    let pair: (String, Vec<u8>) = store
        .db
        .query_row(
            "SELECT split_partner,pin_lineage FROM tab_rows WHERE local_id=?",
            [rows[1].as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(pair, (peer.clone(), "à".as_bytes().to_vec()));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT split_partner FROM tab_rows WHERE local_id=?",
                [peer],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        rows[1].as_str()
    );
    assert!(store.db.query_row("SELECT pending_partner_lineage IS NULL FROM entity_cursors WHERE kind=4 AND identity=?", [survivor.encode()], |r| r.get::<_, bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
