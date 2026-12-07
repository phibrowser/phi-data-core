//! Complete original input versions are disposed only with their actual latest claim.
use super::*;

#[test]
fn coupled_scope_repair_supersedes_older_input_only_with_the_latest_actual_claim() {
    for pair in [false, true] {
        for keep in [false, true] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof, sources, originals) = setup(&mut store, pair);
            let old = store
                .capture_pin_scope_repair(store.token())
                .unwrap()
                .unwrap();
            let previous = decision(&store, &old, 210, true);
            let previous_receipt = store.execute_at(store.token(), &previous, date()).unwrap();
            let old_envelopes:Vec<Vec<u8>>=store.db.prepare("SELECT envelope FROM unreadable_arrivals WHERE inferred_kind=4 ORDER BY tag_hash").unwrap().query_map([],|r|r.get(0)).unwrap().collect::<Result<_,_>>().unwrap();
            let latest = originals
                .iter()
                .enumerate()
                .map(|(i, raw)| {
                    let mut entity = PhiEntity::decode(raw).unwrap();
                    let Some(EntityKind::PinTab(pin)) = &mut entity.kind else {
                        panic!()
                    };
                    pin.title = Some(SettingValue::string(format!("Latest peer {i}"), 200));
                    pin.url = Some(SettingValue::string(
                        format!("https://scope.test/latest/{i}"),
                        201,
                    ));
                    entity.encode()
                })
                .collect::<Vec<_>>();
            let h = begin(&mut store, &private, &proof);
            finish(
                &mut store,
                &h,
                &private,
                &page(
                    b"coupled-newer-version",
                    false,
                    &latest
                        .iter()
                        .map(|raw| metadata_tests::arrival(2, raw))
                        .collect::<Vec<_>>(),
                ),
            )
            .unwrap();
            let stale = application(&store, 211);
            assert!(matches!(
                store.execute_at(store.token(), &stale, date()).unwrap(),
                Outcome::Rejected {
                    reason: Rejection::ScopeApplicationBlocked,
                    ..
                }
            ));
            let next = store
                .capture_pin_scope_repair(store.token())
                .unwrap()
                .expect("complete latest-version repair source");
            assert_ne!(next.case, old.case);
            assert_eq!(next.inputs.len(), 2 * latest.len());
            let choice = decision(&store, &next, 212, keep);
            assert!(matches!(
                store.execute_at(store.token(), &choice, date()).unwrap(),
                Outcome::PinRepairDecisionRecorded { .. }
            ));
            let apply = application(&store, 244);
            let result = store.execute_at(store.token(), &apply, date()).unwrap();
            assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
            assert_remote(&store, &sources, &latest, keep);
            let retired:Vec<(Vec<u8>,i64,i64)>=store.db.prepare("SELECT envelope,disposition,resolved_by_version FROM unreadable_arrivals WHERE inferred_kind=4 AND server_version=1 ORDER BY tag_hash").unwrap().query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap().collect::<Result<_,_>>().unwrap();
            assert_eq!(
                retired,
                old_envelopes
                    .into_iter()
                    .map(|raw| (raw, 4, 2))
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT count(*) FROM entity_cursors WHERE kind=4 AND server_version=2",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                latest.len() as i64
            );
            let after = f.scan();
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(
                store.execute_at(store.token(), &apply, date()).unwrap(),
                result
            );
            assert_eq!(
                store.execute_at(store.token(), &previous, date()).unwrap(),
                previous_receipt
            );
            assert_eq!(f.scan(), after);
        }
    }
}

fn update(raw: &[u8], title: &str, stamp: i64) -> Vec<u8> {
    let mut entity = PhiEntity::decode(raw).unwrap();
    let Some(EntityKind::PinTab(pin)) = &mut entity.kind else {
        panic!()
    };
    pin.title = Some(SettingValue::string(title, stamp));
    entity.encode()
}
fn deliver(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    version: u64,
    pins: &[Vec<u8>],
) {
    let h = begin(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(
            format!("held-version-{version}").as_bytes(),
            false,
            &pins
                .iter()
                .map(|raw| metadata_tests::arrival(version, raw))
                .collect::<Vec<_>>(),
        ),
    )
    .unwrap();
}
fn ready_versions(store: &mut Store<'_, '_>) -> (Request, Sources, Vec<Vec<u8>>) {
    let (private, proof, sources, originals) = setup(store, true);
    let latest = originals
        .iter()
        .map(|raw| update(raw, "Latest pair", 200))
        .collect::<Vec<_>>();
    deliver(store, &private, &proof, 2, &latest);
    let record = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    assert_eq!(record.inputs.len(), 4);
    let choice = decision(store, &record, 210, true);
    assert!(matches!(
        store.execute_at(store.token(), &choice, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    (application(store, 244), sources, latest)
}
#[test]
fn coupled_version_choice_handles_out_of_order_input_and_obsolete_missing_partner_references() {
    for order in [[2, 3], [3, 2]] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof, sources, originals) = setup(&mut store, false);
        let mut incomplete = PhiEntity::decode(&update(&originals[0], "Obsolete", 300)).unwrap();
        let Some(EntityKind::PinTab(pin)) = &mut incomplete.kind else {
            panic!()
        };
        pin.split_partner_uuid = Some(SettingValue::string("never-landed-peer", 300));
        let incomplete = incomplete.encode();
        let latest = update(&originals[0], "Current complete input", 200);
        for version in order {
            deliver(
                &mut store,
                &private,
                &proof,
                version,
                &[if version == 2 {
                    incomplete.clone()
                } else {
                    latest.clone()
                }],
            );
        }
        let record = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .unwrap();
        assert_eq!(record.inputs.len(), 3);
        let choice = decision(&store, &record, 210, false);
        assert!(matches!(
            store.execute_at(store.token(), &choice, date()).unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let apply = application(&store, 244);
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(result, Outcome::Changed(_)));
        assert_remote(&store, &sources, &[latest], false);
        assert_eq!(store.db.query_row("SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=4 AND resolved_by_version=3",[],|r|r.get::<_,i64>(0)).unwrap(),2);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
    }
}
#[test]
fn coupled_version_choice_uses_current_pair_references_with_one_or_both_endpoints_updated() {
    for unlink in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof, sources, mut expected) = setup(&mut store, true);
        let count = if unlink { 2 } else { 1 };
        let mut arrivals = Vec::new();
        for raw in expected.iter_mut().take(count) {
            *raw = update(raw, "Updated endpoint", 200);
            if unlink {
                let mut entity = PhiEntity::decode(raw).unwrap();
                let Some(EntityKind::PinTab(pin)) = &mut entity.kind else {
                    panic!()
                };
                pin.split_partner_uuid = Some(SettingValue::string("", 200));
                *raw = entity.encode();
            }
            arrivals.push(raw.clone());
        }
        deliver(&mut store, &private, &proof, 2, &arrivals);
        let record = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .unwrap();
        assert_eq!(record.inputs.len(), 2 + count);
        let choice = decision(&store, &record, 210, true);
        assert!(matches!(
            store.execute_at(store.token(), &choice, date()).unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let apply = application(&store, 244);
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(result, Outcome::Changed(_)));
        assert_remote(&store, &sources, &expected, true);
        assert_eq!(store.db.query_row("SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=4 AND resolved_by_version=2",[],|r|r.get::<_,i64>(0)).unwrap(),count as i64);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
    }
}
#[test]
fn coupled_version_dispositions_rollback_and_recover_with_the_actual_claim_and_apply_receipt() {
    for failure in [
        Failure::Receipt,
        Failure::PinScopeRepairCompletion,
        Failure::PinScopeJournal,
        Failure::Commit,
    ]
    .into_iter()
    .chain((15..21).map(Failure::PinScope))
    {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (apply, sources, latest) = ready_versions(&mut store);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store.execute_at(store.token(), &apply, date()).is_err(),
            "{failure:?}"
        );
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before);
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(result, Outcome::Changed(_)));
        assert_remote(&store, &sources, &latest, true);
        assert_eq!(store.db.query_row("SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=4 AND resolved_by_version=2",[],|r|r.get::<_,i64>(0)).unwrap(),2);
        let after = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), after);
    }
}
#[test]
fn coupled_version_dispositions_recover_actual_process_exits() {
    for phase in ["uncommitted", "committed"] {
        let f = Fixture::new();
        let (apply, sources, latest) = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            ready_versions(&mut store)
        };
        let before = f.scan();
        let out=std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact","data::tests::sync_tests::pin_tests::publication_tests::repair_page_tests::application_tests::scope_tests::history_tests::closed_repair_scope_crash_child","--nocapture"])
            .env("PHI_SCOPE_HISTORY_CRASH_DATA",&f.path).env("PHI_SCOPE_HISTORY_CRASH_PHASE",phase).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(if phase == "committed" { 72 } else { 71 }),
            "{} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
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
        assert_remote(&store, &sources, &latest, true);
        let after = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), after);
    }
}
#[test]
fn coupled_version_history_requires_superseded_original_sources_after_completion_and_retirement() {
    for mode in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (apply, _, _) = ready_versions(&mut store);
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(result, Outcome::Changed(_)));
        if mode == 2 {
            let operation = OperationId::from_bytes([233; 16]);
            store
                .stage_sync_cleanup(
                    store.token(),
                    operation,
                    OperationId::from_bytes([191; 16]),
                    cleanup::Mode::Reconfigure,
                )
                .unwrap();
            cleanup_tests::quiesce(&mut store, operation);
            store
                .retire_local_sync_metadata(store.token(), operation)
                .unwrap();
        } else {
            let sql = if mode == 0 {
                "DELETE FROM lifecycle_journals WHERE kind=34 AND expected_revision=(SELECT min(expected_revision) FROM lifecycle_journals WHERE kind=34)"
            } else {
                "DELETE FROM lifecycle_journals WHERE kind=34 AND expected_revision=(SELECT max(expected_revision) FROM lifecycle_journals WHERE kind=34)"
            };
            assert_eq!(store.db.execute(sql, []).unwrap(), 2);
            let before = f.scan();
            assert!(store.execute_at(store.token(), &apply, date()).is_err());
            assert_eq!(f.scan(), before);
        }
        drop(store);
        if mode == 2 {
            let mut store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(
                store.execute_at(store.token(), &apply, date()).unwrap(),
                result
            );
        } else {
            assert!(Store::open(&mut control, &f.path).is_err());
        }
    }
}
