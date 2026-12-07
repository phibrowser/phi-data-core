//! One complete conversion can contain automatic P4 and explicit local repair.
use super::*;
use phi_core::pins::scope::repair::{Action, Choice, Decision};

#[test]
fn coupled_p4_composes_existing_update_independent_create_and_explicit_choice() {
    let f = fixture();
    // Start with one native App pin, then obtain its Space copies through real
    // conversion. Differing local assets create the explicit base contribution.
    {
        let db = f.connection();
        db.execute(
            "UPDATE data_settings SET actual_pin_scope=0,desired_pin_scope=0",
            [],
        )
        .unwrap();
        db.execute("DELETE FROM tab_assets WHERE tab_id='pin-a'", [])
            .unwrap();
        db.execute("DELETE FROM tab_rows WHERE local_id='pin-a'", [])
            .unwrap();
        db.execute("UPDATE tab_rows SET pin_owner_kind=0,pin_owner_id='',profile_id=NULL,space_ref_kind=NULL,space_id=NULL WHERE local_id='other-pin'",[]).unwrap();
        db.execute("INSERT INTO spaces SELECT 'z-extra',profile_id,'Extra',color_hex,icon_name,2,2,created_at,updated_at,0,0 FROM spaces WHERE local_id='work'",[]).unwrap();
    }
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = enroll(&mut store);
    let original = change(&payload(&store), |p| {
        p.pin_uuid = "established-mixed-target".into();
        p.title = Some(wire::SettingValue::string("Established target", 100));
    });
    let h = sync_tests::begin(&mut store, &private, &proof);
    sync_tests::finish(
        &mut store,
        &h,
        &private,
        &sync_tests::page(b"mixed-existing-base", false, &[entry(&original, 1)]),
    )
    .unwrap();
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    let key = Key::new("established-mixed-target".into(), wire::PinOwner::App).unwrap();
    let old_row = claim(&store, &key).expect("real original claim");
    let (leave, outcome) = choose(&mut store, Scope::Space, 180);
    let leave = application(&leave, &outcome, 181);
    let outcome = store.execute_at(store.token(), &leave, date()).unwrap();
    assert!(
        matches!(outcome, Outcome::Changed(_)),
        "initial conversion: {outcome:?}"
    );
    let work: String = store.db.query_row("SELECT local_id FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=2 AND pin_owner_id='work' AND pin_lineage=?",[BASE.as_bytes()],|r|r.get(0)).unwrap();
    let generation = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .generation;
    let edit = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([183; 16]),
        expected_revision: None,
        command: Command::EditPin(phi_core::pins::Edit {
            id: LocalTabId::new(work.clone()).unwrap(),
            owner: Owner::Space {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                space: SpaceRef::Space(LocalSpaceId::new("work".into()).unwrap()),
            },
            scope_generation: generation,
            title: Some("é".into()),
            url: None,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &edit, date()).unwrap(),
        Outcome::Changed(_)
    ));
    store.commit_lifecycle(|db| {
        assert_eq!(db.execute("UPDATE tab_assets SET bytes=x'998877' WHERE pane=0 AND tab_id IN(SELECT local_id FROM tab_rows WHERE pin_owner_kind=2 AND pin_owner_id='z-extra' AND pin_lineage=?)",[BASE.as_bytes()])?,1);
        Ok(())
    }).unwrap();
    let (back, outcome) = choose(&mut store, Scope::App, 201);
    let apply = application(&back, &outcome, 202);
    let matched = payload(&store);
    let base = change(&matched, |p| {
        p.pin_uuid = "new-independent-mixed".into();
        p.title = Some(wire::SettingValue::string("Independent remote base", 200));
    });
    let updated = change(&original, |p| {
        p.title = Some(wire::SettingValue::string("Updated retained target", 300));
        p.rank = Some(wire::SettingValue::string("z", 301));
    });
    let h = sync_tests::begin(&mut store, &private, &proof);
    sync_tests::finish(
        &mut store,
        &h,
        &private,
        &sync_tests::page(
            b"mixed-existing-update",
            false,
            &[entry(&base, 1), entry(&matched, 1), entry(&updated, 2)],
        ),
    )
    .unwrap();
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    let record = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    assert!(
        record
            .retained_targets
            .iter()
            .any(|r| r.as_str() == old_row)
    );
    assert!(
        !record
            .contributions
            .iter()
            .any(|c| c.source.as_str() == work),
        "proven P4 stays automatic"
    );
    let choice = choice(&store, &record, 210, false);
    assert!(matches!(
        store.execute_at(store.token(), &choice, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let result = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
    assert_eq!(claim(&store, &key), Some(old_row.clone()));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT title FROM tab_rows WHERE local_id=?",
                [&old_row],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "Updated retained target"
    );
    let automatic = claim(
        &store,
        &Key::new(DERIVED.into(), wire::PinOwner::App).unwrap(),
    )
    .unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT bytes FROM tab_assets WHERE tab_id=? AND pane=0",
                [&automatic],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        vec![0, 255, 1]
    );
    let independent = claim(
        &store,
        &Key::new("new-independent-mixed".into(), wire::PinOwner::App).unwrap(),
    )
    .unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM tab_assets WHERE tab_id=?",
                [&independent],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    let after = f.scan();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        result
    );
    assert_eq!(f.scan(), after);
}

#[test]
fn coupled_p4_incoming_edges_close_the_whole_explicit_component() {
    for keep in [false, true] {
        let f = fixture_with_split(true);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let derived = change(&payload(&store), |p| {
            p.split_partner_uuid = Some(wire::SettingValue::string(BASE, 84))
        });
        let base = change(&derived, |p| {
            p.pin_uuid = BASE.into();
            p.split_partner_uuid = Some(wire::SettingValue::string(DERIVED, 84));
        });
        let apply = stage(&mut store, &[base, derived]);
        let before = images(&store);
        let record = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .unwrap();
        assert_eq!(record.contributions.len(), 4);
        let choice = choice(&store, &record, 210, keep);
        assert!(matches!(
            store.execute_at(store.token(), &choice, date()).unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
        let after = images(&store);
        for (row, original) in before {
            assert_eq!(after[&row].original, original.original);
        }
        let a = claim(&store, &Key::new(BASE.into(), wire::PinOwner::App).unwrap()).unwrap();
        let b = claim(
            &store,
            &Key::new(DERIVED.into(), wire::PinOwner::App).unwrap(),
        )
        .unwrap();
        for (row, peer) in [(&a, &b), (&b, &a)] {
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT split_partner FROM tab_rows WHERE local_id=?",
                        [row],
                        |r| r.get::<_, String>(0)
                    )
                    .unwrap(),
                *peer
            );
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT count(*) FROM tab_assets WHERE tab_id=?",
                        [row],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                0
            );
        }
        assert_eq!(after.len(), if keep { 10 } else { 6 });
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            outcome
        );
    }
}

fn ready(store: &mut Store<'_, '_>) -> Request {
    let raw = payload(store);
    let base = change(&raw, |p| {
        p.pin_uuid = BASE.into();
        p.title = Some(wire::SettingValue::string("Independent remote base", 84));
    });
    let apply = stage(store, &[base, raw]);
    let record = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    let choice = choice(store, &record, 210, true);
    assert!(matches!(
        store.execute_at(store.token(), &choice, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    apply
}

#[test]
fn coupled_p4_failed_signature_or_complete_local_losslessness_uses_explicit_choices() {
    for different_assets in [false, true] {
        let f = fixture();
        if different_assets {
            let db = f.connection();
            db.execute("INSERT INTO spaces SELECT 'z-extra',profile_id,'Extra',color_hex,icon_name,2,2,created_at,updated_at,0,0 FROM spaces WHERE local_id='work'",[]).unwrap();
            copy(&db, "extra-pin", BASE, 0, Some("Default"));
            db.execute("UPDATE tab_rows SET pin_owner_kind=2,pin_owner_id='z-extra',space_ref_kind=1,space_id='z-extra' WHERE local_id='extra-pin'",[]).unwrap();
            db.execute(
                "UPDATE tab_assets SET bytes=x'998877' WHERE tab_id='extra-pin'",
                [],
            )
            .unwrap();
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let original = payload(&store);
        // Ordinal zero (A27 owner-identity order): without the extra Space,
        // `other-pin` (see `fixture`), so `pin-a` and the arrival take
        // DERIVED. With it, the `pin-a`/`extra-pin` variant ranks by the
        // minimum over its sources; z-extra's minted identity (`08e712ce-…`)
        // sorts before Work's, so that variant takes BASE and the arrival
        // carrying its signature is addressed there.
        let target = if different_assets { BASE } else { DERIVED };
        let input = if different_assets {
            change(&original, |p| p.pin_uuid = BASE.into())
        } else {
            change(&original, |p| {
                p.title = Some(wire::SettingValue::string("Different signature", 84))
            })
        };
        let apply = stage(&mut store, std::slice::from_ref(&input));
        let before = images(&store);
        let record = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .unwrap();
        let sources = record
            .contributions
            .iter()
            .map(|c| c.source.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            sources,
            if different_assets {
                std::collections::BTreeSet::from(["pin-a", "extra-pin"])
            } else {
                std::collections::BTreeSet::from(["pin-a"])
            }
        );
        let choice = choice(&store, &record, 210, true);
        assert!(matches!(
            store.execute_at(store.token(), &choice, date()).unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
        let row = claim(
            &store,
            &Key::new(target.into(), wire::PinOwner::App).unwrap(),
        )
        .unwrap();
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM tab_assets WHERE tab_id=?",
                    [&row],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0,
            "failed P4 must not adopt local assets"
        );
        let after = images(&store);
        for (row, original) in before {
            assert_eq!(after[&row].original, original.original);
        }
        assert_eq!(after.len(), if different_assets { 7 } else { 5 });
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            outcome
        );
    }
}

#[test]
fn coupled_p4_latest_matching_version_supersedes_only_with_its_actual_claim() {
    let f = fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let apply = ready(&mut store);
    let old = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    let current = change(&payload(&store), |p| {
        p.rank = Some(wire::SettingValue::string("Z", 200))
    });
    let private = DevicePrivateKey::from_bytes(&[101; 32]).unwrap();
    let proof = sync_tests::fresh(&mut store, &private);
    let h = sync_tests::begin(&mut store, &private, &proof);
    sync_tests::finish(
        &mut store,
        &h,
        &private,
        &sync_tests::page(b"mixed-p4-current", false, &[entry(&current, 3)]),
    )
    .unwrap();
    let next = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    assert_ne!(old.case, next.case);
    assert_eq!(next.inputs.len(), 3);
    assert_eq!(next.contributions.len(), 1);
    let choice = choice(&store, &next, 211, true);
    assert!(matches!(
        store.execute_at(store.token(), &choice, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
    let key = Key::new(DERIVED.into(), wire::PinOwner::App).unwrap();
    let row = claim(&store, &key).unwrap();
    assert!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM tab_assets WHERE tab_id=?",
                [&row],
                |r| r.get::<_, i64>(0)
            )
            .unwrap()
            > 0
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT server_payload FROM entity_cursors WHERE kind=4 AND identity=?",
                [key.encode()],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        current
    );
    assert_eq!(store.db.query_row("SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=4 AND resolved_by_version=3",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        outcome
    );
}

#[test]
fn coupled_p4_all_rows_claims_and_explicit_completion_recover_as_one_transaction() {
    for failure in (0..17).map(Failure::PinScope).chain([
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::PinScopeRepairCompletion,
        Failure::PinScopeJournal,
        Failure::Commit,
    ]) {
        let f = fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let apply = ready(&mut store);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store.execute_at(store.token(), &apply, date()).is_err(),
            "{failure:?}"
        );
        drop(store);
        if failure != Failure::Commit {
            assert_eq!(f.scan().digest(), before.digest(), "{failure:?}");
        }
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(
            matches!(outcome, Outcome::Changed(_)),
            "{failure:?}: {outcome:?}"
        );
        assert_eq!(images(&store).len(), 5);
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
        let after = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            outcome
        );
        assert_eq!(f.scan().digest(), after.digest());
    }
}

#[test]
fn coupled_p4_mixed_decision_survives_actual_process_exits() {
    for phase in ["uncommitted", "committed"] {
        let f = fixture();
        let apply = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            ready(&mut store)
        };
        let before = f.scan();
        let child=std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact","data::tests::pins::scope::conversion::variants::page_matches::pending::pending_scope_p4_crash_child","--nocapture"]).env("PHI_PENDING_P4_CRASH_DIR",&f.dir).env("PHI_PENDING_P4_CRASH_PHASE",phase).output().unwrap();
        assert_eq!(
            child.status.code(),
            Some(if phase == "committed" { 76 } else { 75 }),
            "{} {}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        if phase == "uncommitted" {
            assert_eq!(f.scan().digest(), before.digest());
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
        let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(outcome, Outcome::Changed(_)));
        assert_eq!(images(&store).len(), 5);
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            outcome
        );
    }
}

#[test]
fn coupled_p4_split_component_stays_automatic_with_an_independent_base_choice() {
    for both in [false, true] {
        for keep in [false, true] {
            let f = fixture_with_split(true);
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let raw = change(&payload(&store), |p| {
                p.split_partner_uuid = Some(wire::SettingValue::string(
                    "9fa5d34c-bcb7-ecf8-ec9b-f9de83d45371",
                    84,
                ))
            });
            let base = change(&raw, |p| {
                p.pin_uuid = BASE.into();
                p.title = Some(wire::SettingValue::string("Independent remote base", 84));
                p.split_partner_uuid = Some(wire::SettingValue::string("", 84));
            });
            let peer = change(&raw, |p| {
                p.pin_uuid = "9fa5d34c-bcb7-ecf8-ec9b-f9de83d45371".into();
                p.split_partner_uuid = Some(wire::SettingValue::string(DERIVED, 84));
            });
            let mut incoming = vec![base, raw];
            if both {
                incoming.push(peer);
            }
            let apply = stage(&mut store, &incoming);
            let before = images(&store);
            let record = store
                .capture_pin_scope_repair(store.token())
                .unwrap()
                .unwrap();
            assert_eq!(
                record
                    .contributions
                    .iter()
                    .map(|c| c.source.as_str())
                    .collect::<std::collections::BTreeSet<_>>(),
                std::collections::BTreeSet::from(["other-pin", "peer-b"])
            );
            let choice = choice(&store, &record, 210, keep);
            assert!(matches!(
                store.execute_at(store.token(), &choice, date()).unwrap(),
                Outcome::PinRepairDecisionRecorded { .. }
            ));
            let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
            assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
            let after = images(&store);
            for (row, original) in before {
                assert_eq!(after[&row].original, original.original);
            }
            let key = Key::new(DERIVED.into(), wire::PinOwner::App).unwrap();
            let row = claim(&store, &key).unwrap();
            let partner: String = store
                .db
                .query_row(
                    "SELECT split_partner FROM tab_rows WHERE local_id=?",
                    [&row],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT split_partner FROM tab_rows WHERE local_id=?",
                        [&partner],
                        |r| r.get::<_, String>(0)
                    )
                    .unwrap(),
                row
            );
            let peer_key = Key::new(
                "9fa5d34c-bcb7-ecf8-ec9b-f9de83d45371".into(),
                wire::PinOwner::App,
            )
            .unwrap();
            assert_eq!(claim(&store, &peer_key), both.then_some(partner));
            assert_eq!(after.len(), if keep { 9 } else { 7 });
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(images(&store), after);
            assert_eq!(
                store.execute_at(store.token(), &apply, date()).unwrap(),
                outcome
            );
        }
    }
}

fn choice(
    store: &Store<'_, '_>,
    record: &pin_scope::RepairInspection,
    operation: u8,
    keep: bool,
) -> Request {
    Request {
        store: store.token.store,
        operation: OperationId::from_bytes([operation; 16]),
        expected_revision: None,
        command: Command::RecordPinRepairDecision(Decision {
            case: record.case,
            evidence_digest: record.digest,
            generation: record.pending.intent.generation,
            sources: record.sources.clone(),
            choices: record
                .contributions
                .iter()
                .map(|contribution| Choice {
                    contribution: contribution.clone(),
                    action: if keep {
                        Action::KeepNew {
                            partner: record
                                .rows
                                .iter()
                                .find(|r| r.row.id == contribution.source)
                                .and_then(|r| r.row.split_partner.as_ref())
                                .and_then(|id| {
                                    record.contributions.iter().find(|c| &c.source == id)
                                })
                                .cloned(),
                        }
                    } else {
                        Action::Archive
                    },
                })
                .collect(),
        }),
    }
}

#[test]
fn coupled_p4_keeps_automatic_match_when_an_independent_base_requires_a_choice() {
    for keep in [false, true] {
        let f = fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let matched = payload(&store);
        let base = change(&matched, |pin| {
            pin.pin_uuid = BASE.into();
            pin.title = Some(wire::SettingValue::string("Independent remote base", 84));
            pin.rank = Some(wire::SettingValue::string("V", 90));
        });
        let apply = stage(&mut store, &[base.clone(), matched.clone()]);
        let before = images(&store);
        let record = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .unwrap();
        assert_eq!(record.inputs.len(), 2);
        assert_eq!(
            record.contributions.len(),
            1,
            "valid P4 needs no user choice"
        );
        assert_eq!(record.contributions[0].source.as_str(), "other-pin");
        let choice = choice(&store, &record, 210, keep);
        assert!(matches!(
            store.execute_at(store.token(), &choice, date()).unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
        let after = images(&store);
        for source in ["pin-a", "other-pin"] {
            assert_eq!(after[source].original, before[source].original);
        }
        let matched_key = Key::new(DERIVED.into(), wire::PinOwner::App).unwrap();
        let matched_row = claim(&store, &matched_key).expect("actual P4 claim");
        let base_key = Key::new(BASE.into(), wire::PinOwner::App).unwrap();
        let base_row = claim(&store, &base_key).expect("independent remote claim");
        assert_ne!(matched_row, base_row);
        assert_eq!(after.len(), if keep { 5 } else { 4 });
        let assets = |row: &str| {
            store
                .db
                .query_row(
                    "SELECT count(*) FROM tab_assets WHERE tab_id=?",
                    [row],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap()
        };
        assert_eq!(assets(&matched_row), assets("pin-a"));
        assert!(assets(&matched_row) > 0);
        assert_eq!(assets(&base_row), 0);
        for (key, raw) in [(&base_key, &base), (&matched_key, &matched)] {
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT server_payload FROM entity_cursors WHERE kind=4 AND identity=?",
                        [key.encode()],
                        |r| r.get::<_, Vec<u8>>(0)
                    )
                    .unwrap(),
                *raw
            );
        }
        assert_eq!(store.db.query_row("SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=10",[],|r|r.get::<_,i64>(0)).unwrap(),2);
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM lifecycle_journals WHERE kind=31",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(images(&store), after);
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            outcome
        );
    }
}
