//! Incoming links must close a repair component even when the original rows
//! were unpaired. A genuinely absent counterpart remains a retained raw hold.
use super::*;

#[test]
fn actual_incoming_split_edges_join_originally_unpaired_sources_before_repair() {
    // Keeps the settle pass off: it witnesses staging and a host's decision of a case with incoming split references (M4).
    crate::data::tests::keep_pin_repair_cases();
    for keep in [false, true] {
        for local_wins in [false, true] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            app_scope(&mut store);
            let h = drain(&mut store, &private, &proof, &[]);
            claim_tests::settle_empty(&mut store, &h, &private);
            let rows = claim_tests::create(&mut store, 2, false, 230);
            let keys: Vec<_> = rows.iter().map(|r| identity(&store, r)).collect();
            let incoming: Vec<_> = (0..2)
                .map(|i| {
                    arrival(
                        1,
                        &pin(
                            keys[i].lineage(),
                            keys[1 - i].lineage(),
                            if i == 0 { "V" } else { "W" },
                            if local_wins { 1 } else { 1_000_000_000 },
                        ),
                    )
                })
                .collect();
            drain(&mut store, &private, &proof, &incoming);
            let cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
            assert_eq!(
                cases.len(),
                1,
                "both retained incoming halves form one complete repair component"
            );
            let record = &cases[0].record;
            assert_eq!(record.component().sources.len(), 2);
            assert!(
                record
                    .component()
                    .sources
                    .iter()
                    .all(|s| s.partner.is_none())
            );
            assert_eq!(
                record
                    .component()
                    .pins
                    .iter()
                    .flat_map(|p| &p.arrivals)
                    .count(),
                2
            );
            assert!(matches!(
                store
                    .execute_at(store.token(), &decision(record, keep), date())
                    .unwrap(),
                Outcome::PinRepairDecisionRecorded { .. }
            ));
            let request = application(record);
            let outcome = store.execute_at(store.token(), &request, date()).unwrap();
            assert!(matches!(outcome, Outcome::PinRepairResolved { .. }));
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            for (i, row) in rows.iter().enumerate() {
                let partner: Option<String> = store
                    .db
                    .query_row(
                        "SELECT split_partner FROM tab_rows WHERE local_id=?",
                        [row.as_str()],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(
                    partner.as_deref(),
                    (!local_wins).then(|| rows[1 - i].as_str())
                );
            }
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
                *record
            );
            let saved = store
                .inspect_pin_repair(store.token(), record.case())
                .unwrap()
                .unwrap();
            let copies = saved.decision.as_ref().unwrap().plan.created();
            assert_eq!(copies.len(), if keep { 2 } else { 0 });
            for copy in copies {
                let partner: Option<String> = store
                    .db
                    .query_row(
                        "SELECT split_partner FROM tab_rows WHERE local_id=?",
                        [copy.row.as_str()],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert!(partner.is_none(), "kept originals remain unpaired");
            }
        }
    }
}

#[test]
fn incoming_repair_keeps_old_pair_evidence_while_applying_a_different_whole_pairing() {
    // Keeps the settle pass off: it witnesses staging and a host's decision of a case with incoming split references (M4).
    crate::data::tests::keep_pin_repair_cases();
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(&mut store, &private, &proof, &[]);
    claim_tests::settle_empty(&mut store, &h, &private);
    let mut rows = claim_tests::create(&mut store, 2, true, 230);
    rows.extend(claim_tests::create(&mut store, 2, true, 231));
    let keys: Vec<_> = rows.iter().map(|r| identity(&store, r)).collect();
    let old_peers = [1, 0, 3, 2];
    let new_peers = [2, 3, 0, 1];
    let incoming: Vec<_> = (0..4)
        .map(|i| {
            arrival(
                1,
                &pin(
                    keys[i].lineage(),
                    keys[new_peers[i]].lineage(),
                    "V",
                    1_000_000_000,
                ),
            )
        })
        .collect();
    drain(&mut store, &private, &proof, &incoming);
    let cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
    assert_eq!(cases.len(), 1);
    let record = &cases[0].record;
    assert_eq!(record.component().sources.len(), 4);
    for (i, row) in rows.iter().enumerate() {
        let source = record
            .component()
            .sources
            .iter()
            .find(|s| &s.row == row)
            .unwrap();
        assert_eq!(source.partner.as_ref(), Some(&rows[old_peers[i]]));
    }
    assert!(matches!(
        store
            .execute_at(store.token(), &decision(record, true), date())
            .unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    assert!(matches!(
        store
            .execute_at(store.token(), &application(record), date())
            .unwrap(),
        Outcome::PinRepairResolved { .. }
    ));
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    let saved = store
        .inspect_pin_repair(store.token(), record.case())
        .unwrap()
        .unwrap();
    assert_eq!(saved.record, *record);
    let copies = saved.decision.as_ref().unwrap().plan.created();
    assert_eq!(copies.len(), 4);
    for (i, row) in rows.iter().enumerate() {
        let partner: String = store
            .db
            .query_row(
                "SELECT split_partner FROM tab_rows WHERE local_id=?",
                [row.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(partner, rows[new_peers[i]].as_str());
        let copy = copies
            .iter()
            .find(|p| &p.contribution.source == row)
            .unwrap();
        let peer = copies
            .iter()
            .find(|p| p.contribution.source == rows[old_peers[i]])
            .unwrap();
        let partner: String = store
            .db
            .query_row(
                "SELECT split_partner FROM tab_rows WHERE local_id=?",
                [copy.row.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(partner, peer.row.as_str());
    }
}

#[test]
fn incoming_dependency_cannot_turn_a_one_sided_link_into_a_successful_repair() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(&mut store, &private, &proof, &[]);
    claim_tests::settle_empty(&mut store, &h, &private);
    let rows = claim_tests::create(&mut store, 2, false, 230);
    let keys: Vec<_> = rows.iter().map(|r| identity(&store, r)).collect();
    let incoming = [
        arrival(
            1,
            &pin(keys[0].lineage(), keys[1].lineage(), "V", 1_000_000_000),
        ),
        arrival(1, &pin(keys[1].lineage(), "", "W", 1_000_000_000)),
    ];
    drain(&mut store, &private, &proof, &incoming);
    let cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
    assert_eq!(cases.len(), 1);
    let record = &cases[0].record;
    assert_eq!(record.component().sources.len(), 2);
    assert!(matches!(
        store
            .execute_at(store.token(), &decision(record, false), date())
            .unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let pending = store
        .inspect_pin_repair(store.token(), record.case())
        .unwrap();
    let clock = store.control.state().unwrap().high_water;
    assert!(matches!(
        store
            .execute_at(store.token(), &application(record), date())
            .unwrap(),
        Outcome::Rejected {
            reason: Rejection::RepairApplicationBlocked,
            ..
        }
    ));
    assert_eq!(store.control.state().unwrap().high_water, clock);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .inspect_pin_repair(store.token(), record.case())
            .unwrap(),
        pending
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
    for (i, row) in rows.iter().enumerate() {
        let (title, partner): (String, Option<String>) = store
            .db
            .query_row(
                "SELECT title,split_partner FROM tab_rows WHERE local_id=?",
                [row.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(title, format!("new pin {i}"));
        assert!(partner.is_none());
        let tag = EntityKey {
            kind: Kind::Pin,
            identity: keys[i].encode(),
        }
        .tag()
        .unwrap();
        assert!(store.db.query_row("SELECT disposition=0 FROM unreadable_arrivals WHERE tag_hash=? AND server_version=1",
            [tag], |r| r.get::<_, bool>(0)).unwrap());
    }
}

#[test]
fn incoming_split_refresh_joins_old_cases_atomically_and_retains_both_histories() {
    // Keeps the settle pass off: it witnesses staging and a host's decision of a case with incoming split references (M4).
    crate::data::tests::keep_pin_repair_cases();
    for failure in [
        Some(Failure::SyncPinRepair(0)),
        Some(Failure::SyncPinRepairRefresh(0)),
        Some(Failure::SyncPinRepairRefresh(1)),
        Some(Failure::SyncPage(0)),
        Some(Failure::SyncPage(1)),
        Some(Failure::Row),
        Some(Failure::Sequence),
        Some(Failure::Commit),
        None,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(&mut store, &private, &proof, &[]);
        claim_tests::settle_empty(&mut store, &h, &private);
        let rows = claim_tests::create(&mut store, 2, false, 230);
        let keys: Vec<_> = rows.iter().map(|r| identity(&store, r)).collect();
        let first: Vec<_> = keys
            .iter()
            .map(|k| arrival(1, &pin(k.lineage(), "", "V", 500)))
            .collect();
        drain(&mut store, &private, &proof, &first);
        let original = crate::pin_repairs::pending_in_view(&store.db).unwrap();
        assert_eq!(original.len(), 2);
        let choice = decision(&original[0].record, true);
        let choice_receipt = store.execute_at(store.token(), &choice, date()).unwrap();
        let original = crate::pin_repairs::pending_in_view(&store.db).unwrap();
        let input: Vec<_> = (0..2)
            .map(|i| {
                arrival(
                    2,
                    &pin(keys[i].lineage(), keys[1 - i].lineage(), "W", 1_000_000_000),
                )
            })
            .collect();
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        let (revision, sequence) = header(&store.db).unwrap();
        store.failure = failure;
        let result = finish(
            &mut store,
            &h,
            &private,
            &page(b"joined-pin-cases", false, &input),
        );
        assert_eq!(result.is_err(), failure.is_some(), "{failure:?}");
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
        if failure.is_none() || failure == Some(Failure::Commit) {
            assert_eq!(header(&store.db).unwrap(), (revision + 1, sequence + 1));
            assert_eq!(cases.len(), 3);
            assert_eq!(cases.iter().filter(|c| c.is_pending()).count(), 1);
            let next = cases.iter().find(|c| c.is_pending()).unwrap();
            assert_eq!(next.record.component().sources.len(), 2);
            assert!(next.decision.is_none());
            for old in &original {
                let saved = cases
                    .iter()
                    .find(|p| p.record.case() == old.record.case())
                    .unwrap();
                assert_eq!(saved.record, old.record);
                assert_eq!(saved.decision, old.decision);
                let link = saved.superseded.as_ref().unwrap();
                assert_eq!(link.successor, next.record.case());
                assert_eq!(link.sequence.get(), sequence + 1);
                assert_eq!(link.revision.get(), revision + 1);
            }
            assert_eq!(
                store
                    .sync_state(store.token())
                    .unwrap()
                    .unwrap()
                    .marker
                    .as_deref(),
                Some(b"joined-pin-cases".as_slice())
            );
        } else {
            assert_eq!(f.scan(), before, "{failure:?}");
            assert_eq!(cases, original);
        }
        assert_eq!(
            store.execute_at(store.token(), &choice, date()).unwrap(),
            choice_receipt
        );
    }
}
