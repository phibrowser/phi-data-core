//! Established target merges must preserve their exact original association.
use super::*;

#[test]
fn coupled_existing_pair_links_unlinks_reorders_and_waits_for_its_actual_peer() {
    for (mut updates, reorder, independent, relink, one_sided) in [
        (1, false, false, false, false),
        (2, false, false, false, false),
        (1, true, false, false, false),
        (1, true, true, false, false),
        (2, false, false, true, false),
        (1, false, false, false, true),
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof, _, first_payloads) = setup(&mut store, true);
        if relink {
            let unlinked = first_payloads
                .iter()
                .map(|raw| {
                    let mut e = PhiEntity::decode(raw).unwrap();
                    let Some(EntityKind::PinTab(p)) = &mut e.kind else {
                        panic!()
                    };
                    p.split_partner_uuid = Some(SettingValue::string("", 200));
                    metadata_tests::arrival(2, &e.encode())
                })
                .collect::<Vec<_>>();
            let h = begin(&mut store, &private, &proof);
            finish(
                &mut store,
                &h,
                &private,
                &page(b"original-unlink", false, &unlinked),
            )
            .unwrap();
        }
        let record = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .unwrap();
        let choose = decision(&store, &record, 210, false);
        store.execute_at(store.token(), &choose, date()).unwrap();
        let first = application(&store, 211);
        assert!(matches!(
            store.execute_at(store.token(), &first, date()).unwrap(),
            Outcome::Changed(_)
        ));
        let originals = store.db.prepare("SELECT c.local_claim,c.server_payload FROM entity_cursors c JOIN tab_rows t ON t.local_id=c.local_claim WHERE c.kind=4 ORDER BY t.local_index").unwrap().query_map([], |r| Ok((r.get::<_,String>(0)?, r.get::<_,Vec<u8>>(1)?))).unwrap().collect::<Result<Vec<_>,_>>().unwrap();
        assert_eq!(originals.len(), 2);
        change(&mut store, Scope::Profile, 220);
        let forward = application(&store, 221);
        assert!(matches!(
            store.execute_at(store.token(), &forward, date()).unwrap(),
            Outcome::Changed(_)
        ));
        change(&mut store, Scope::App, 223);
        let mut payloads = originals
            .iter()
            .take(updates)
            .enumerate()
            .map(|(i, (_, raw))| {
                let mut e = PhiEntity::decode(raw).unwrap();
                let Some(EntityKind::PinTab(p)) = &mut e.kind else {
                    panic!()
                };
                p.title = Some(SettingValue::string(format!("Existing updated {i}"), 300));
                if reorder {
                    p.rank = Some(SettingValue::string("z", 302));
                }
                if relink {
                    let peer = PhiEntity::decode(&originals[1 - i].1).unwrap();
                    let Some(EntityKind::PinTab(peer)) = peer.kind else {
                        panic!()
                    };
                    p.split_partner_uuid = Some(SettingValue::string(peer.pin_uuid, 301));
                } else if updates == 2 || one_sided {
                    p.split_partner_uuid = Some(SettingValue::string("", 301));
                }
                e.encode()
            })
            .collect::<Vec<_>>();
        if independent {
            let mut e = PhiEntity::decode(&originals[0].1).unwrap();
            let Some(EntityKind::PinTab(p)) = &mut e.kind else {
                panic!()
            };
            p.pin_uuid = "new-independent-round-trip".into();
            p.title = Some(SettingValue::string("Independent remote", 302));
            p.rank = Some(SettingValue::string("U", 302));
            p.split_partner_uuid = Some(SettingValue::string("", 302));
            payloads.push(e.encode());
        }
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"existing-pair",
                false,
                &payloads
                    .iter()
                    .map(|p| metadata_tests::arrival(if relink { 3 } else { 2 }, p))
                    .collect::<Vec<_>>(),
            ),
        )
        .unwrap();
        if one_sided {
            let before = f.scan();
            assert!(
                matches!(
                    store.capture_pin_scope_repair(store.token()),
                    Err(Error::UnsupportedState) | Ok(None)
                ),
                "do not prompt for choices while the exact peer contradicts the unlink"
            );
            assert_eq!(f.scan(), before);
            let mut peer = PhiEntity::decode(&originals[1].1).unwrap();
            let Some(EntityKind::PinTab(p)) = &mut peer.kind else {
                panic!()
            };
            p.title = Some(SettingValue::string("Existing updated 1", 300));
            p.split_partner_uuid = Some(SettingValue::string("", 301));
            let h = begin(&mut store, &private, &proof);
            finish(
                &mut store,
                &h,
                &private,
                &page(
                    b"actual-counterpart",
                    false,
                    &[metadata_tests::arrival(2, &peer.encode())],
                ),
            )
            .unwrap();
            updates = 2;
        }
        let record = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .expect("the original exact peer closes a single-endpoint update");
        let choose = decision(&store, &record, 224, false);
        assert!(matches!(
            store.execute_at(store.token(), &choose, date()).unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let apply = application(&store, 244);
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(
            matches!(result, Outcome::Changed(_)),
            "{updates}: {result:?}"
        );
        for (i, (row, _)) in originals.iter().enumerate() {
            let (title, partner): (String, Option<String>) = store
                .db
                .query_row(
                    "SELECT title,split_partner FROM tab_rows WHERE local_id=?",
                    [row],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            if i < updates {
                assert_eq!(title, format!("Existing updated {i}"));
            }
            assert_eq!(
                partner,
                (updates == 1 || relink).then(|| originals[1 - i].0.clone())
            );
        }
        if reorder {
            let order = store.db.prepare("SELECT local_id FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0 AND pin_dormant=0 ORDER BY local_index").unwrap().query_map([], |r|r.get::<_,String>(0)).unwrap().collect::<Result<Vec<_>,_>>().unwrap();
            assert_eq!(
                &order[order.len() - 2..],
                &[originals[1].0.clone(), originals[0].0.clone()]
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
            if independent { 3 } else { 2 }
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
}

#[test]
fn coupled_existing_target_merges_actual_newer_input_during_a_scope_round_trip() {
    existing_target_round_trip(false);
}

#[test]
fn coupled_existing_target_preserves_local_intent_assets_and_unknown_fields() {
    existing_target_round_trip(true);
}

fn existing_target_round_trip(local_edit: bool) {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let TargetReady {
        row,
        server: old_server,
        plaintext: next,
        apply,
        ..
    } = target_ready(&mut store, local_edit);
    let result = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
    let (actual_row,server,version,payload):(String,String,i64,Vec<u8>)=store.db.query_row("SELECT local_claim,server_id,server_version,server_payload FROM entity_cursors WHERE kind=4",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
    assert_eq!(
        (actual_row, server, version, payload),
        (row.as_str().into(), old_server, 2, next.clone())
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT title FROM tab_rows WHERE local_id=?",
                [row.as_str()],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        if local_edit {
            "Accepted local target title"
        } else {
            "Updated existing remote target"
        }
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT bytes FROM tab_assets WHERE tab_id=? AND pane=0 AND format=0",
                [row.as_str()],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        vec![0xaa, 0xff, 0, 0x7e]
    );
    let (reconciled, outbound): (Vec<u8>, Option<Vec<u8>>) = store
        .db
        .query_row(
            "SELECT reconciled_payload,pending_outbound FROM entity_cursors WHERE kind=4",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(outbound, local_edit.then(|| reconciled.clone()));
    let merged = PhiEntity::decode(&reconciled).unwrap();
    let Some(EntityKind::PinTab(p)) = merged.kind else {
        panic!()
    };
    assert_eq!(p.unknown, vec![0x78, 91]);
    assert_eq!(p.title.unwrap().unknown, vec![0xa0, 6, 99]);
    assert_eq!(p.url.unwrap().str(), "https://scope.test/remote-update");
    let after = f.scan();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        result
    );
    assert_eq!(f.scan(), after);
}

struct TargetReady {
    private: DevicePrivateKey,
    proof: DeviceAuthorization,
    row: LocalTabId,
    server: String,
    plaintext: Vec<u8>,
    apply: Request,
}
fn target_ready(store: &mut Store<'_, '_>, local_edit: bool) -> TargetReady {
    let (private, proof, _, _) = setup(store, false);
    let record = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    let choose = decision(store, &record, 210, false);
    assert!(matches!(
        store.execute_at(store.token(), &choose, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let first = application(store, 211);
    assert!(matches!(
        store.execute_at(store.token(), &first, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let (row, old_server, old_payload): (String, String, Vec<u8>) = store
        .db
        .query_row(
            "SELECT local_claim,server_id,server_payload FROM entity_cursors WHERE kind=4",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    let row = LocalTabId::new(row).unwrap();
    store
        .commit_lifecycle(|db| {
            db.execute(
                "INSERT INTO tab_assets VALUES(?,0,0,x'aaff007e',NULL,NULL)",
                [row.as_str()],
            )?;
            Ok(())
        })
        .unwrap();
    if local_edit {
        let generation = store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .generation;
        let edit = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([212; 16]),
            expected_revision: None,
            command: Command::EditPin(phi_core::pins::Edit {
                id: row.clone(),
                owner: Owner::App,
                scope_generation: generation,
                title: Some("Accepted local target title".into()),
                url: None,
            }),
        };
        assert!(matches!(
            store.execute_at(store.token(), &edit, date()).unwrap(),
            Outcome::Changed(_)
        ));
    }

    change(store, Scope::Profile, 220);
    let forward = application(store, 221);
    assert!(matches!(
        store.execute_at(store.token(), &forward, date()).unwrap(),
        Outcome::Changed(_)
    ));
    change(store, Scope::App, 223);
    let mut entity = PhiEntity::decode(&old_payload).unwrap();
    let Some(EntityKind::PinTab(pin)) = &mut entity.kind else {
        panic!()
    };
    pin.title = Some(SettingValue::string("Updated existing remote target", 300));
    pin.rank = Some(SettingValue::string("W", 301));
    pin.unknown = vec![0x78, 91];
    pin.title.as_mut().unwrap().unknown = vec![0xa0, 6, 99];
    pin.url = Some(SettingValue::string(
        "https://scope.test/remote-update",
        303,
    ));
    let next = entity.encode();
    let h = begin(store, &private, &proof);
    finish(
        store,
        &h,
        &private,
        &page(
            b"existing-target-update",
            false,
            &[metadata_tests::arrival(2, &next)],
        ),
    )
    .unwrap();
    let record = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .expect("known target update must have a complete scope repair plan");
    assert_eq!(record.retained_targets, vec![row.clone()]);
    assert_eq!(record.inputs.len(), 1);
    let choose = decision(store, &record, 224, false);
    assert!(matches!(
        store.execute_at(store.token(), &choose, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let apply = application(store, 202);
    TargetReady {
        private,
        proof,
        row,
        server: old_server,
        plaintext: next,
        apply,
    }
}

#[test]
fn coupled_existing_claim_and_ordinary_projection_rollback_every_write() {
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
    .chain((0..9).map(Failure::PinScope))
    {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let ready = target_ready(&mut store, true);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store
                .execute_at(store.token(), &ready.apply, date())
                .is_err(),
            "unreached {failure:?}"
        );
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let result = store
            .execute_at(store.token(), &ready.apply, date())
            .unwrap();
        assert!(
            matches!(result, Outcome::Changed(_)),
            "{failure:?}: {result:?}"
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT local_claim,server_payload FROM entity_cursors WHERE kind=4",
                    [],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
                )
                .unwrap(),
            (ready.row.as_str().into(), ready.plaintext)
        );
        let after = f.scan();
        assert_eq!(
            store
                .execute_at(store.token(), &ready.apply, date())
                .unwrap(),
            result
        );
        assert_eq!(f.scan(), after);
    }
}

#[test]
fn coupled_existing_claim_recovers_actual_process_exits() {
    for phase in ["uncommitted", "committed"] {
        let f = Fixture::new();
        let ready = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            target_ready(&mut store, true)
        };
        let before = f.scan();
        let child = std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact","data::tests::pins::scope::conversion::variants::page_matches::pending::pending_scope_p4_crash_child","--nocapture"]).env("PHI_PENDING_P4_CRASH_DIR",&f.dir).env("PHI_PENDING_P4_CRASH_PHASE",phase).output().unwrap();
        assert_eq!(
            child.status.code(),
            Some(if phase == "committed" { 76 } else { 75 }),
            "{} {}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        if phase == "uncommitted" {
            assert_eq!(f.scan(), before);
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .receipt(store.token(), ready.apply.operation)
                .unwrap()
                .is_some(),
            phase == "committed"
        );
        let result = store
            .execute_at(store.token(), &ready.apply, date())
            .unwrap();
        assert!(matches!(result, Outcome::Changed(_)));
        let after = f.scan();
        assert_eq!(
            store
                .execute_at(store.token(), &ready.apply, date())
                .unwrap(),
            result
        );
        assert_eq!(f.scan(), after);
    }
}

#[test]
fn coupled_existing_claim_refreshes_actual_newer_versions_and_preserves_source_receipts() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let ready = target_ready(&mut store, false);
    let mut entity = PhiEntity::decode(&ready.plaintext).unwrap();
    let Some(EntityKind::PinTab(pin)) = &mut entity.kind else {
        panic!()
    };
    pin.title = Some(SettingValue::string("Actual version three", 400));
    let latest = entity.encode();
    let h = begin(&mut store, &ready.private, &ready.proof);
    finish(
        &mut store,
        &h,
        &ready.private,
        &page(
            b"existing-v3",
            false,
            &[metadata_tests::arrival(3, &latest)],
        ),
    )
    .unwrap();
    assert!(matches!(
        store
            .execute_at(store.token(), &ready.apply, date())
            .unwrap(),
        Outcome::Rejected {
            reason: Rejection::ScopeApplicationBlocked,
            ..
        }
    ));
    let record = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    assert_eq!(record.inputs.len(), 2);
    let choice = decision(&store, &record, 225, true);
    assert!(matches!(
        store.execute_at(store.token(), &choice, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let apply = application(&store, 226);
    let result = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT local_claim,server_version,server_payload FROM entity_cursors WHERE kind=4",
                [],
                |r| Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Vec<u8>>(2)?
                ))
            )
            .unwrap(),
        (ready.row.as_str().into(), 3, latest)
    );
    assert_eq!(store.db.query_row("SELECT disposition,resolved_by_version FROM unreadable_arrivals WHERE inferred_kind=4 AND server_version=2",[],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?))).unwrap(),(4,3));
    let after = f.scan();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        result
    );
    assert!(matches!(
        store
            .execute_at(store.token(), &ready.apply, date())
            .unwrap(),
        Outcome::Rejected {
            reason: Rejection::ScopeApplicationBlocked,
            ..
        }
    ));
    assert_eq!(f.scan(), after);
}
