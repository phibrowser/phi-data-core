//! Populated scope conversion proves complete retained input before writing rows.
use super::empty_tests::{held, pin_inputs};
use super::*;
use crate::data::pin_scope::follower::{Progress, Trigger};
use phi_core::ids::{Generation, LocalProfileId, LocalTabId};
use phi_core::pins::Owner;
fn setup(
    store: &mut Store<'_, '_>,
    source: Scope,
    target: Scope,
    pair: bool,
) -> (DevicePrivateKey, LocalTabId, Vec<u8>, Vec<Vec<u8>>) {
    setup_input(store, source, target, pair, true)
}
fn setup_input(
    store: &mut Store<'_, '_>,
    source: Scope,
    target: Scope,
    pair: bool,
    remote_choice: bool,
) -> (DevicePrivateKey, LocalTabId, Vec<u8>, Vec<Vec<u8>>) {
    let (private, proof) = paired(store);
    let h = begin(store, &private, &proof);
    finish(
        store,
        &h,
        &private,
        &page(
            b"input-owner-space",
            false,
            &[metadata_tests::arrival(1, &bookmark_tests::space())],
        ),
    )
    .unwrap();
    store
        .commit_lifecycle(|db| {
            fixture_pin_scope(db, i64::from(phi_core::pins::scope::scope_number(source)))
        })
        .unwrap();
    let profile = LocalProfileId::new("Default".into()).unwrap();
    let owner = match source {
        Scope::App => Owner::App,
        Scope::Profile => Owner::Profile(profile),
        Scope::Space => Owner::Space {
            profile,
            space: SpaceRef::Default,
        },
    };
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([193; 16]),
        expected_revision: None,
        command: Command::CreatePins(phi_core::pins::Create {
            owner,
            scope_generation: Generation::new(0).unwrap(),
            index: None,
            entries: vec![phi_core::pins::NewPin {
                panes: Vec::new(),
                title: "Original source".into(),
                url: phi_core::bookmarks::creation::UrlInput::Serialized(
                    "https://scope.test/original".into(),
                ),
                partner: None,
                layout: None,
            }],
        }),
    };
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &request, date()).unwrap()
    else {
        panic!()
    };
    store
        .commit_lifecycle(|db| {
            db.execute(
                "INSERT INTO tab_assets VALUES(?,0,0,x'00ff0123',NULL,NULL)",
                [ids[0].as_str()],
            )?;
            Ok(())
        })
        .unwrap();
    let original = pin_image(store, &ids[0]);
    let owner = match target {
        Scope::App => wire::PinOwner::App,
        Scope::Profile => wire::PinOwner::Profile(metadata_tests::mapped(store).0),
        Scope::Space => wire::PinOwner::Space("default-space".into()),
    };
    let pins = pin_inputs(owner, pair);
    let remote = payload([(
        "PhiPinnedTabScope",
        SettingValue::string(phi_core::settings::pin_scope::name(target), 100),
    )]);
    let mut entries: Vec<_> = pins.iter().map(|p| metadata_tests::arrival(1, p)).collect();
    if remote_choice {
        entries.push(incoming(1, &remote));
    }
    let h = begin(store, &private, &proof);
    finish(
        store,
        &h,
        &private,
        &page(b"populated-scope-input", false, &entries),
    )
    .unwrap();
    (private, ids[0].clone(), original, pins)
}
#[test]
fn populated_scope_follows_six_directions_only_after_complete_noncolliding_input_proof() {
    for source in [Scope::App, Scope::Profile, Scope::Space] {
        for target in [Scope::App, Scope::Profile, Scope::Space] {
            if source == target {
                continue;
            }
            for pair in [false, true] {
                let f = Fixture::new();
                let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
                let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
                let mut store = Store::open(&mut control, &f.path).unwrap();
                let (private, source_id, original, pins) = setup(&mut store, source, target, pair);
                let raw = held(&store);
                let sources = input_tests::proofs(&store);
                assert_eq!(sources.len(), pins.len());
                drop(store);
                let mut store = Store::open(&mut control, &f.path).unwrap();
                let result = store
                    .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
                    .unwrap();
                assert!(
                    matches!(result, Progress::Applied { .. }),
                    "{source:?}->{target:?}: {result:?}"
                );
                let scope = store.inspect_pin_scope(store.token()).unwrap().unwrap();
                assert_eq!(
                    (scope.actual, scope.desired, scope.generation.get()),
                    (target, target, 1)
                );
                assert!(scope.pending.is_none());
                assert_eq!(held(&store), raw);
                assert_eq!(input_tests::proofs(&store), sources);
                assert_eq!(pin_image(&store, &source_id), original);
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
                    crate::data::tests::scope_formats(&store.db),
                    (22, 8),
                    "A27 order: v22 around the v8 body"
                );
                drop(store);
                let mut store = Store::open(&mut control, &f.path).unwrap();
                let proof = fresh(&mut store, &private);
                let h = begin(&mut store, &private, &proof);
                finish(
                    &mut store,
                    &h,
                    &private,
                    &page(b"populated-input-retry", false, &[]),
                )
                .unwrap();
                let received: Vec<Vec<u8>> = store
                    .db
                    .prepare(
                        "SELECT server_payload FROM entity_cursors WHERE kind=4 ORDER BY identity",
                    )
                    .unwrap()
                    .query_map([], |r| r.get(0))
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                assert_eq!(received, pins);
                assert_eq!(pin_image(&store, &source_id), original);
                assert_eq!(
                    store
                        .db
                        .query_row(
                            "SELECT count(*) FROM tab_assets WHERE bytes=x'00ff0123'",
                            [],
                            |r| r.get::<_, i64>(0)
                        )
                        .unwrap(),
                    2
                );
                drop(store);
                Store::open(&mut control, &f.path).unwrap();
            }
        }
    }
}
#[test]
fn populated_scope_input_and_whole_conversion_recover_every_write_boundary() {
    let failures = (0..=6).map(Failure::PinScope).chain([
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::PinScopeJournal,
        Failure::Commit,
    ]);
    for failure in failures {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (_, source, original, _) = setup(&mut store, Scope::Profile, Scope::App, true);
        let raw = held(&store);
        let sources = input_tests::proofs(&store);
        let before = f.scan();
        store.failure = Some(failure);
        let result = store.follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()));
        if failure == Failure::Commit {
            assert_eq!(result, Err(Error::CommitOutcomeUnknown));
        } else {
            assert!(
                matches!(result, Ok(Progress::Waiting(_))),
                "{failure:?}: {result:?}"
            );
            assert_eq!(f.scan(), before);
        }
        assert_eq!(held(&store), raw);
        assert_eq!(input_tests::proofs(&store), sources);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let result = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        assert_eq!(
            matches!(result, Progress::Stable),
            failure == Failure::Commit
        );
        assert!(matches!(
            result,
            Progress::Stable | Progress::Applied { .. }
        ));
        assert_eq!(held(&store), raw);
        assert_eq!(pin_image(&store, &source), original);
        assert_eq!(input_tests::proofs(&store), sources);
    }
}
#[test]
fn populated_scope_process_exit_child() {
    let Ok(dir) = std::env::var("PHI_SCOPE_OCCUPIED_CRASH_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    let phase = std::env::var("PHI_SCOPE_OCCUPIED_CRASH_PHASE").unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut lock = locking::AccountLock::acquire(&dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let path = dir.join("data.sqlite");
    let mut store = Store::open(&mut control, &path).unwrap();
    fs::write(
        dir.join("scope-occupied-before.digest"),
        verification::scan(&path, &snapshot::Control::default(), |_| {})
            .unwrap()
            .digest(),
    )
    .unwrap();
    if phase == "uncommitted" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(73) }))
            .unwrap();
    }
    assert!(matches!(
        store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap(),
        Progress::Applied { .. }
    ));
    std::process::exit(74);
}
#[test]
fn populated_scope_process_exit_keeps_original_input_and_only_committed_conversion() {
    for phase in ["uncommitted", "committed"] {
        let f = Fixture::new();
        let sources;
        let raw;
        {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            setup(&mut store, Scope::Profile, Scope::App, true);
            sources = input_tests::proofs(&store);
            raw = held(&store);
        }
        let child=std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact","data::tests::sync_tests::settings_tests::publish_tests::scope_settings_tests::remote_tests::occupied_tests::populated_scope_process_exit_child","--nocapture"]).env("PHI_SCOPE_OCCUPIED_CRASH_DIR",&f.dir).env("PHI_SCOPE_OCCUPIED_CRASH_PHASE",phase).output().unwrap();
        assert_eq!(
            child.status.code(),
            Some(if phase == "uncommitted" { 73 } else { 74 }),
            "{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        if phase == "uncommitted" {
            assert_eq!(
                f.scan().digest().as_slice(),
                fs::read(f.dir.join("scope-occupied-before.digest")).unwrap()
            );
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(input_tests::proofs(&store), sources);
        assert_eq!(held(&store), raw);
        assert_eq!(
            store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .actual,
            if phase == "uncommitted" {
                Scope::Profile
            } else {
                Scope::App
            }
        );
        let result = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        assert_eq!(matches!(result, Progress::Stable), phase == "committed");
        assert!(matches!(
            result,
            Progress::Stable | Progress::Applied { .. }
        ));
    }
}

#[test]
fn populated_scope_never_ignores_missing_input_identity_aliases_or_split_references() {
    for gate in 0..6 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, source, _, _) = setup(
            &mut store,
            if gate == 5 {
                Scope::App
            } else {
                Scope::Profile
            },
            if gate == 5 {
                Scope::Profile
            } else {
                Scope::App
            },
            gate == 4,
        );
        if gate < 3 {
            let lineage: Vec<u8> = store
                .db
                .query_row(
                    "SELECT pin_lineage FROM tab_rows WHERE local_id=?",
                    [source.as_str()],
                    |r| r.get(0),
                )
                .unwrap();
            let lineage =
                phi_core::pin_identity::local_lineage_key(std::str::from_utf8(&lineage).unwrap());
            let mut candidate =
                PhiEntity::decode(&pin_inputs(wire::PinOwner::App, false)[0]).unwrap();
            let Some(EntityKind::PinTab(pin)) = &mut candidate.kind else {
                panic!()
            };
            if gate == 2 {
                pin.pin_uuid = "incoming-reference".into();
                pin.split_partner_uuid = Some(SettingValue::string(lineage, 40));
            } else {
                pin.pin_uuid = lineage;
                if gate == 1 {
                    pin.owner = wire::PinOwner::Profile("app".into());
                }
            }
            let proof = fresh(&mut store, &private);
            let h = begin(&mut store, &private, &proof);
            finish(
                &mut store,
                &h,
                &private,
                &page(
                    b"conflicting-scope-input",
                    false,
                    &[metadata_tests::arrival(1, &candidate.encode())],
                ),
            )
            .unwrap();
            assert_eq!(input_tests::proofs(&store).len(), 2);
        } else if gate < 5 {
            store.commit_lifecycle(|db| {db.execute("DELETE FROM lifecycle_journals WHERE kind=34 AND operation_uuid=(SELECT min(operation_uuid) FROM lifecycle_journals WHERE kind=34)",[])?;Ok(())}).unwrap();
            assert_eq!(input_tests::proofs(&store).len(), usize::from(gate == 4));
        } else {
            store
                .commit_lifecycle(|db| {
                    db.execute(
                        "INSERT INTO profiles VALUES('Other','other-guid',NULL,NULL,NULL,0,0,0)",
                        [],
                    )?;
                    Ok(())
                })
                .unwrap();
        }
        let before = f.scan();
        let pins_before = input_tests::pin_snapshot(&store);
        let held_before = held(&store);
        let state_before = store.inspect_pin_scope(store.token()).unwrap();
        let receipts_before: i64 = store
            .db
            .query_row("SELECT count(*) FROM command_receipts", [], |r| r.get(0))
            .unwrap();
        let high = store.control.state().unwrap().high_water;
        let result = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        if gate == 0 {
            let Progress::RepairRequired {
                case,
                evidence_digest,
            } = result
            else {
                panic!("gate {gate}: {result:?}")
            };
            let record = store
                .inspect_pin_scope_repair(store.token(), case)
                .unwrap()
                .unwrap();
            assert_eq!(record.digest, evidence_digest);
            assert_eq!(record.contributions.len(), 1);
            assert!(record.decision.is_none() && record.completion.is_none());
            assert_eq!(input_tests::pin_snapshot(&store), pins_before);
            assert_eq!(held(&store), held_before);
            assert_eq!(
                store.inspect_pin_scope(store.token()).unwrap(),
                state_before
            );
            assert_eq!(
                store
                    .db
                    .query_row("SELECT count(*) FROM command_receipts", [], |r| r
                        .get::<_, i64>(0))
                    .unwrap(),
                receipts_before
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
            let captured = f.scan();
            assert!(
                // Review G2-F4: a later Wake waits on the reported case.
                matches!(store.follow_pin_scope_at(store.token(), 1, Trigger::Wake, Some(date())).unwrap(), Progress::Waiting(w) if w.dependencies.contains(&crate::data::pin_scope::follower::Dependency::IdentityRepair { case: Some(case) }))
            );
            assert_eq!(f.scan(), captured);
        } else {
            assert!(
                matches!(result, Progress::Waiting(_)),
                "gate {gate}: {result:?}"
            );
            assert_eq!(f.scan(), before);
        }
        assert_eq!(store.control.state().unwrap().high_water, high);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn populated_scope_history_requires_exact_original_input_sources_after_landing_and_cleanup() {
    for mutation in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, _, _) = setup(&mut store, Scope::Profile, Scope::App, false);
        let result = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        assert!(matches!(result, Progress::Applied { .. }));
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"history-input-landed", false, &[]),
        )
        .unwrap();
        if mutation == 0 {
            let saved = input_tests::proofs(&store);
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
            drop(store);
            let store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(input_tests::proofs(&store), saved);
            continue;
        }
        if mutation == 1 {
            store
                .db
                .execute("DELETE FROM lifecycle_journals WHERE kind=34", [])
                .unwrap();
        } else if mutation == 2 {
            let mut bytes = input_tests::proofs(&store).remove(0);
            let at = b"phi-pin-scope-input-v1\0".len() + 16;
            let len = u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap()) as usize;
            let revision_at = at + 8 + len + 8;
            let revision =
                i64::from_be_bytes(bytes[revision_at..revision_at + 8].try_into().unwrap()) - 1;
            bytes[revision_at..revision_at + 8].copy_from_slice(&revision.to_be_bytes());
            let digest: [u8; 32] = Sha256::digest(&bytes).into();
            store.db.execute("UPDATE lifecycle_journals SET expected_revision=?,evidence=?,decision_digest=? WHERE kind=34",params![revision,bytes,digest.as_slice()]).unwrap();
        } else {
            store
                .db
                .execute(
                    "UPDATE lifecycle_journals SET format_version=7 WHERE kind=31",
                    [],
                )
                .unwrap();
        }
        let before = f.scan();
        drop(store);
        assert!(
            Store::open(&mut control, &f.path).is_err(),
            "mutation {mutation}"
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn local_scope_choice_waits_for_page_owned_proof_then_retries_without_redelivery() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, source, original, pins) =
        setup_input(&mut store, Scope::Profile, Scope::App, false, false);
    assert!(input_tests::proofs(&store).is_empty());
    let (choice, _) = change(&mut store, Scope::App, 194);
    let raw = held(&store);
    let before = f.scan();
    assert!(matches!(
        store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap(),
        Progress::Waiting(_)
    ));
    assert_eq!(f.scan(), before);
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"local-scope-input-capture", false, &[]),
    )
    .unwrap();
    assert_eq!(input_tests::proofs(&store).len(), 1);
    assert_eq!(
        store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .pending
            .unwrap()
            .operation,
        choice.operation
    );
    assert!(matches!(
        store
            .follow_pin_scope_at(store.token(), 1, Trigger::ExplicitRetry, Some(date()))
            .unwrap(),
        Progress::Applied { .. }
    ));
    assert_eq!(pin_image(&store, &source), original);
    // Retry bookkeeping may change on the capture page; conversion itself does
    // not declare this original input applied or manufacture a claim.
    assert_eq!(held(&store).len(), raw.len());
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=0",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=33",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    assert_eq!(
        crate::data::tests::scope_formats(&store.db),
        (22, 8),
        "A27 order: v22 around the v8 body"
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"local-scope-input-landed", false, &[]),
    )
    .unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT server_payload FROM entity_cursors WHERE kind=4",
                [],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        pins[0]
    );
    assert_eq!(pin_image(&store, &source), original);
}

#[test]
fn populated_scope_checks_exact_established_wire_spelling_before_local_lineage_normalization() {
    for alias in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        store
            .commit_lifecycle(|db| fixture_pin_scope(db, 1))
            .unwrap();
        let owner = metadata_tests::mapped(&store).0;
        let legacy = "ǅ:\u{301}x";
        assert!(phi_core::pin_identity::accepts_lineage(legacy));
        let mut original =
            PhiEntity::decode(&pin_inputs(wire::PinOwner::Profile(owner.clone()), false)[0])
                .unwrap();
        let Some(EntityKind::PinTab(pin)) = &mut original.kind else {
            panic!()
        };
        pin.pin_uuid = legacy.into();
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"established-scope-source",
                false,
                &[metadata_tests::arrival(1, &original.encode())],
            ),
        )
        .unwrap();
        let source: String = store
            .db
            .query_row(
                "SELECT local_claim FROM entity_cursors WHERE kind=4",
                [],
                |r| r.get(0),
            )
            .unwrap();
        store
            .commit_lifecycle(|db| {
                db.execute(
                    "UPDATE tab_rows SET pin_lineage=?,pin_projection_seed=NULL WHERE local_id=?",
                    params![
                        phi_core::pin_identity::local_lineage_key(legacy).as_bytes(),
                        source
                    ],
                )?;
                Ok(())
            })
            .unwrap();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let source = LocalTabId::new(source).unwrap();
        let before_source = pin_image(&store, &source);
        let mut incoming_pin =
            PhiEntity::decode(&pin_inputs(wire::PinOwner::App, false)[0]).unwrap();
        if alias {
            let Some(EntityKind::PinTab(pin)) = &mut incoming_pin.kind else {
                panic!()
            };
            pin.pin_uuid = "ǅ".into();
            pin.owner = wire::PinOwner::Profile(format!("\u{301}x:{owner}"));
            assert_eq!(
                phi_core::sync::prepared::EntityKey::from_payload(&incoming_pin.encode())
                    .unwrap()
                    .tag()
                    .unwrap(),
                phi_core::sync::prepared::EntityKey::from_payload(&original.encode())
                    .unwrap()
                    .tag()
                    .unwrap()
            );
        }
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"established-scope-input",
                false,
                &[
                    incoming(
                        1,
                        &payload([("PhiPinnedTabScope", SettingValue::string("app", 100))]),
                    ),
                    metadata_tests::arrival(if alias { 2 } else { 1 }, &incoming_pin.encode()),
                ],
            ),
        )
        .unwrap();
        assert_eq!(input_tests::proofs(&store).len(), 1);
        let before = f.scan();
        let result = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        assert_eq!(
            matches!(result, Progress::Waiting(_)),
            alias,
            "alias={alias}: {result:?}"
        );
        if alias {
            assert_eq!(f.scan(), before);
        } else {
            assert!(matches!(result, Progress::Applied { .. }));
        }
        assert_eq!(pin_image(&store, &source), before_source);
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT server_payload FROM entity_cursors WHERE kind=4",
                    [],
                    |r| r.get::<_, Vec<u8>>(0)
                )
                .unwrap(),
            original.encode()
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
