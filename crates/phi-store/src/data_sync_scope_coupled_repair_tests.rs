//! Authenticated remote identities and explicit local choices share one Apply.
use super::*;
#[path = "data_sync_scope_existing_claim_tests.rs"]
mod existing_claims;
#[path = "data_sync_scope_coupled_version_tests.rs"]
mod versions;
use phi_core::{
    ids::{Generation, LocalProfileId, LocalTabId},
    pins::{
        Owner,
        scope::repair::{Action, Choice, Decision},
    },
};

type Sources = Vec<(LocalTabId, Vec<u8>)>;
fn setup(
    store: &mut Store<'_, '_>,
    pair: bool,
) -> (DevicePrivateKey, DeviceAuthorization, Sources, Vec<Vec<u8>>) {
    let (private, proof) = paired(store);
    store
        .commit_lifecycle(|db| fixture_pin_scope(db, 1))
        .unwrap();
    let create = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([180; 16]),
        expected_revision: None,
        command: Command::CreatePins(phi_core::pins::Create {
            owner: Owner::Profile(LocalProfileId::new("Default".into()).unwrap()),
            scope_generation: Generation::new(0).unwrap(),
            index: None,
            entries: (0..if pair { 2 } else { 1 })
                .map(|i| phi_core::pins::NewPin {
                    panes: Vec::new(),
                    title: format!("Local {i}"),
                    url: phi_core::bookmarks::creation::UrlInput::Serialized(format!(
                        "https://scope.test/local/{i}"
                    )),
                    partner: pair.then_some(1 - i),
                    layout: pair.then(|| "retained-layout".into()),
                })
                .collect(),
        }),
    };
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &create, date()).unwrap()
    else {
        panic!()
    };
    store
        .commit_lifecycle(|db| {
            for id in &ids {
                db.execute(
                    "INSERT INTO tab_assets VALUES(?,0,0,x'00ff0123',NULL,NULL)",
                    [id.as_str()],
                )?;
            }
            Ok(())
        })
        .unwrap();
    let sources = ids
        .iter()
        .map(|id| (id.clone(), pin_image(store, id)))
        .collect();
    let lineages: Vec<String> = ids
        .iter()
        .map(|id| {
            let raw: Vec<u8> = store
                .db
                .query_row(
                    "SELECT pin_lineage FROM tab_rows WHERE local_id=?",
                    [id.as_str()],
                    |r| r.get(0),
                )
                .unwrap();
            phi_core::pin_identity::local_lineage_key(std::str::from_utf8(&raw).unwrap())
        })
        .collect();
    let inputs = lineages
        .iter()
        .enumerate()
        .map(|(i, lineage)| {
            let mut entity = PhiEntity::decode(&held_pin(40)).unwrap();
            let Some(EntityKind::PinTab(pin)) = &mut entity.kind else {
                panic!()
            };
            pin.pin_uuid = lineage.clone();
            pin.title = Some(SettingValue::string(format!("Remote {i}"), 40));
            pin.rank = Some(SettingValue::string(if i == 0 { "V" } else { "W" }, 40));
            pin.split_partner_uuid = Some(SettingValue::string(
                if pair {
                    lineages[1 - i].clone()
                } else {
                    String::new()
                },
                40,
            ));
            entity.encode()
        })
        .collect::<Vec<_>>();
    let mut arrivals = vec![incoming(
        1,
        &payload([("PhiPinnedTabScope", SettingValue::string("app", 100))]),
    )];
    arrivals.extend(inputs.iter().map(|raw| metadata_tests::arrival(1, raw)));
    let h = begin(store, &private, &proof);
    finish(
        store,
        &h,
        &private,
        &page(b"coupled-scope-input", false, &arrivals),
    )
    .unwrap();
    (private, proof, sources, inputs)
}
fn decision(
    store: &Store<'_, '_>,
    record: &crate::data::pin_scope::RepairInspection,
    op: u8,
    keep: bool,
) -> Request {
    Request {
        store: store.token.store,
        operation: OperationId::from_bytes([op; 16]),
        expected_revision: None,
        command: Command::RecordPinRepairDecision(Decision {
            case: record.case,
            evidence_digest: record.digest,
            generation: record.pending.intent.generation,
            sources: record.sources.clone(),
            choices: record
                .contributions
                .iter()
                .cloned()
                .map(|contribution| {
                    let partner = record
                        .rows
                        .iter()
                        .find(|r| r.row.id == contribution.source)
                        .unwrap()
                        .row
                        .split_partner
                        .as_ref()
                        .and_then(|id| record.contributions.iter().find(|c| &c.source == id))
                        .cloned();
                    Choice {
                        contribution,
                        action: if keep {
                            Action::KeepNew { partner }
                        } else {
                            Action::Archive
                        },
                    }
                })
                .collect(),
        }),
    }
}
fn application(store: &Store<'_, '_>, op: u8) -> Request {
    let p = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .pending
        .unwrap();
    Request {
        store: store.token.store,
        operation: OperationId::from_bytes([op; 16]),
        expected_revision: None,
        command: Command::ApplyPinScope(ApplyScope {
            transition: p.operation,
            desired_revision: p.revision,
        }),
    }
}
fn ready(store: &mut Store<'_, '_>, pair: bool, keep: bool) -> (Request, Sources, Vec<Vec<u8>>) {
    let (_, _, sources, inputs) = setup(store, pair);
    let record = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    let request = decision(store, &record, 210, keep);
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    (application(store, 244), sources, inputs)
}
fn assert_remote(store: &Store<'_, '_>, sources: &Sources, inputs: &[Vec<u8>], keep: bool) {
    for (id, raw) in sources {
        assert_eq!(pin_image(store, id), *raw);
    }
    let mut ids = Vec::new();
    for raw in inputs {
        let key = phi_core::pin_identity::Seed::new(raw.clone())
            .unwrap()
            .key()
            .clone();
        let (id, payload): (String, Vec<u8>) = store
            .db
            .query_row(
                "SELECT local_claim,server_payload FROM entity_cursors WHERE kind=4 AND identity=?",
                [key.encode()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(payload, *raw);
        assert!(!sources.iter().any(|(old, _)| old.as_str() == id));
        let image = pin_image(store, &LocalTabId::new(id.clone()).unwrap());
        assert!(
            crate::pin_evidence::decode_original(&image)
                .unwrap()
                .assets()
                .is_empty()
        );
        ids.push(id);
    }
    for (i, id) in ids.iter().enumerate() {
        let partner: Option<String> = store
            .db
            .query_row(
                "SELECT split_partner FROM tab_rows WHERE local_id=?",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        let entity = PhiEntity::decode(&inputs[i]).unwrap();
        let Some(EntityKind::PinTab(pin)) = entity.kind else {
            panic!()
        };
        let expected = wire::value(&pin.split_partner_uuid).str();
        let expected = if expected.is_empty() {
            None
        } else {
            Some(
                inputs
                    .iter()
                    .enumerate()
                    .find_map(|(j, raw)| {
                        let seed = phi_core::pin_identity::Seed::new(raw.clone()).unwrap();
                        (seed.key().lineage() == expected && seed.key().owner() == &pin.owner)
                            .then(|| ids[j].clone())
                    })
                    .expect("complete expected remote component"),
            )
        };
        assert_eq!(partner, expected);
    }
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap(),
        (sources.len() * (2 + usize::from(keep))) as i64
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=10",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        inputs.len() as i64
    );
    let scope = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert_eq!(scope.actual, Scope::App);
    assert!(scope.pending.is_none());
}
#[test]
fn coupled_scope_repair_preserves_remote_identity_and_archives_or_copies_local_contribution() {
    for pair in [false, true] {
        for keep in [false, true] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (_, _, sources, inputs) = setup(&mut store, pair);
            let high = store.control.state().unwrap().high_water;
            let record = store
                .capture_pin_scope_repair(store.token())
                .unwrap()
                .unwrap();
            assert_eq!(record.contributions.len(), sources.len());
            assert_eq!(record.inputs.len(), inputs.len());
            assert_eq!(store.control.state().unwrap().high_water, high);
            let choice = decision(&store, &record, 210, keep);
            let chosen = store.execute_at(store.token(), &choice, date()).unwrap();
            assert!(matches!(chosen, Outcome::PinRepairDecisionRecorded { .. }));
            let apply = application(&store, 244);
            let result = store.execute_at(store.token(), &apply, date()).unwrap();
            assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
            assert_remote(&store, &sources, &inputs, keep);
            let after = f.scan();
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(
                store.execute_at(store.token(), &apply, date()).unwrap(),
                result
            );
            assert_eq!(
                store.execute_at(store.token(), &choice, date()).unwrap(),
                chosen
            );
            assert_eq!(f.scan(), after);
        }
    }
}
#[test]
fn coupled_scope_repair_rolls_back_every_row_cursor_disposition_and_completion_write() {
    for failure in [
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::PinScopeJournal,
        Failure::PinScopeRepairCompletion,
        Failure::Commit,
    ]
    .into_iter()
    .chain((0..19).map(Failure::PinScope))
    {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (apply, sources, inputs) = ready(&mut store, true, true);
        let before = f.scan();
        store.failure = Some(failure);
        let result = store.execute_at(store.token(), &apply, date());
        // Six rows: 2 deletions, 12 row/asset writes, scope, then 4 cursor/raw writes.
        assert!(result.is_err(), "unreached {failure:?}: {result:?}");
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(
            matches!(result, Outcome::Changed(_)),
            "{failure:?}: {result:?}"
        );
        assert_remote(&store, &sources, &inputs, true);
        let after = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), after);
    }
}
#[test]
fn coupled_scope_repair_recovers_actual_process_exits() {
    for phase in ["uncommitted", "committed"] {
        let f = Fixture::new();
        let (apply, sources, inputs) = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            ready(&mut store, true, true)
        };
        let before = f.scan();
        let out=std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","data::tests::sync_tests::pin_tests::publication_tests::repair_page_tests::application_tests::scope_tests::history_tests::closed_repair_scope_crash_child","--nocapture"])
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
        assert_remote(&store, &sources, &inputs, true);
        let after = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), after);
    }
}
#[test]
fn coupled_scope_repair_requires_exact_original_inputs_choices_and_completion_receipts() {
    for sql in [
        "DELETE FROM lifecycle_journals WHERE kind=34",
        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=34",
        "DELETE FROM lifecycle_journals WHERE kind=35",
        "DELETE FROM lifecycle_journals WHERE kind=36",
        "DELETE FROM lifecycle_journals WHERE kind=31",
        "DELETE FROM command_receipts WHERE operation_uuid=(SELECT target_identity FROM lifecycle_journals WHERE kind=31)",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (apply, _, _) = ready(&mut store, false, true);
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        assert!(store.db.execute(sql, []).unwrap() > 0);
        let before = f.scan();
        assert!(
            store.execute_at(store.token(), &apply, date()).is_err(),
            "{sql}"
        );
        assert_eq!(f.scan(), before);
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
    }
}
#[test]
fn coupled_scope_repair_refreshes_complete_source_when_new_input_changes_a_recorded_choice() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof, _, _) = setup(&mut store, false);
    let record = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    let choice = decision(&store, &record, 210, true);
    let chosen = store.execute_at(store.token(), &choice, date()).unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"coupled-new-input",
            false,
            &[metadata_tests::arrival(1, &held_pin(41))],
        ),
    )
    .unwrap();
    let rejected = application(&store, 211);
    assert!(matches!(
        store.execute_at(store.token(), &rejected, date()).unwrap(),
        Outcome::Rejected {
            reason: Rejection::ScopeApplicationBlocked,
            ..
        }
    ));
    let next = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    assert_ne!(next.case, record.case);
    assert_eq!(next.inputs.len(), 2);
    let next_choice = decision(&store, &next, 212, false);
    assert!(matches!(
        store
            .execute_at(store.token(), &next_choice, date())
            .unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let apply = application(&store, 244);
    let result = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
    assert_eq!(
        store.execute_at(store.token(), &choice, date()).unwrap(),
        chosen
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        result
    );
}

#[test]
fn coupled_scope_repair_preserves_incomplete_conflicting_and_changed_server_input_without_partial_writes()
 {
    for mode in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof, sources, inputs) = setup(&mut store, false);
        let record = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .unwrap();
        let choice = decision(&store, &record, 210, true);
        let chosen = store.execute_at(store.token(), &choice, date()).unwrap();
        let unrelated = held_pin(41);
        let mut entity = PhiEntity::decode(if mode == 1 || mode == 3 {
            &inputs[0]
        } else {
            &unrelated
        })
        .unwrap();
        let Some(EntityKind::PinTab(pin)) = &mut entity.kind else {
            panic!()
        };
        pin.title = Some(SettingValue::string("Changed peer", 200));
        if mode == 0 {
            pin.split_partner_uuid = Some(SettingValue::string("absent-peer", 200));
        }
        if mode == 2 {
            pin.owner = wire::PinOwner::Profile("unmapped-owner".into());
        }
        let mut arrival = metadata_tests::arrival(if mode == 1 { 2 } else { 1 }, &entity.encode());
        if mode == 1 {
            let decoded = wire::updates::decode_entity(&arrival).unwrap();
            let original = crate::data::tests::sync_tests::bytes(1, decoded.id.as_bytes());
            assert!(arrival.starts_with(&original));
            arrival = [
                crate::data::tests::sync_tests::bytes(1, b"unrelated-server-identity"),
                arrival[original.len()..].to_vec(),
            ]
            .concat();
        }
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"coupled-unsupported-input", false, &[arrival]),
        )
        .unwrap();
        let before = f.scan();
        assert!(
            matches!(
                store.capture_pin_scope_repair(store.token()),
                Err(Error::UnsupportedState) | Ok(None)
            ),
            "mode {mode}"
        );
        assert_eq!(f.scan(), before);
        let apply = application(&store, 244);
        assert!(
            matches!(
                store.execute_at(store.token(), &apply, date()).unwrap(),
                Outcome::Rejected {
                    reason: Rejection::ScopeApplicationBlocked,
                    ..
                }
            ),
            "mode {mode}"
        );
        for (id, raw) in sources {
            assert_eq!(pin_image(&store, &id), raw);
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
            0
        );
        assert_eq!(
            store.execute_at(store.token(), &choice, date()).unwrap(),
            chosen
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn coupled_scope_repair_cannot_relabel_a_source_as_legacy_local_only_evidence() {
    use sha2::{Digest, Sha256};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    setup(&mut store, false);
    let record = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    let raw: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=35",
            [],
            |r| r.get(0),
        )
        .unwrap();
    // New captures write the kind-35 v6 coupled magic (v5 ordinal-zero rules
    // plus the A27 owner-identity order; same layout).
    let magic = b"phi-pin-scope-repair-source-v6\0";
    assert!(raw.starts_with(magic));
    assert_eq!(raw[magic.len()], 0);
    let mut forged = b"phi-pin-scope-repair-source-v1\0".to_vec();
    forged.extend(&raw[magic.len() + 1..]);
    store.db.execute("UPDATE lifecycle_journals SET format_version=1,evidence=?,decision_digest=? WHERE kind=35",params![forged,Sha256::digest(&forged).as_slice()]).unwrap();
    let before = f.scan();
    assert!(
        store
            .inspect_pin_scope_repair(store.token(), record.case)
            .is_err()
    );
    assert_eq!(f.scan(), before);
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_err());
}

#[test]
fn coupled_scope_repair_keeps_an_established_target_and_its_claim_through_a_round_trip() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof, _, _) = setup(&mut store, false);
    let record = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    let request = decision(&store, &record, 210, false);
    store.execute_at(store.token(), &request, date()).unwrap();
    let first = application(&store, 211);
    assert!(matches!(
        store.execute_at(store.token(), &first, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let (retained, cursor): (String, Vec<u8>) = store
        .db
        .query_row(
            "SELECT local_claim,server_payload FROM entity_cursors WHERE kind=4",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let retained = LocalTabId::new(retained).unwrap();
    let image = pin_image(&store, &retained);
    change(&mut store, Scope::Profile, 220);
    let forward = application(&store, 221);
    let result = store.execute_at(store.token(), &forward, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
    let generation = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .generation;
    let create = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([222; 16]),
        expected_revision: None,
        command: Command::CreatePins(phi_core::pins::Create {
            owner: Owner::Profile(LocalProfileId::new("Default".into()).unwrap()),
            scope_generation: generation,
            index: None,
            entries: vec![phi_core::pins::NewPin {
                panes: Vec::new(),
                title: "New local contribution".into(),
                url: phi_core::bookmarks::creation::UrlInput::Serialized(
                    "https://scope.test/new".into(),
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
    let lineage: Vec<u8> = store
        .db
        .query_row(
            "SELECT pin_lineage FROM tab_rows WHERE local_id=?",
            [ids[0].as_str()],
            |r| r.get(0),
        )
        .unwrap();
    let mut incoming_pin = PhiEntity::decode(&held_pin(200)).unwrap();
    let Some(EntityKind::PinTab(pin)) = &mut incoming_pin.kind else {
        panic!()
    };
    pin.pin_uuid =
        phi_core::pin_identity::local_lineage_key(std::str::from_utf8(&lineage).unwrap());
    pin.rank = Some(SettingValue::string("z", 200));
    change(&mut store, Scope::App, 223);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"coupled-retained-target",
            false,
            &[metadata_tests::arrival(1, &incoming_pin.encode())],
        ),
    )
    .unwrap();
    let record = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    assert_eq!(record.retained_targets, vec![retained.clone()]);
    let choose = decision(&store, &record, 224, false);
    assert!(matches!(
        store.execute_at(store.token(), &choose, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let apply = application(&store, 244);
    let result = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
    assert_eq!(pin_image(&store, &retained), image);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT server_payload FROM entity_cursors WHERE kind=4 AND local_claim=?",
                [retained.as_str()],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        cursor
    );
    let raw: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=31 AND target_identity=?",
            [apply.operation.as_bytes().as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        raw.windows(b"phi-pin-scope-conversion-v17\0".len())
            .any(|w| w == b"phi-pin-scope-conversion-v17\0")
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        result
    );
    assert_eq!(pin_image(&store, &retained), image);
}
