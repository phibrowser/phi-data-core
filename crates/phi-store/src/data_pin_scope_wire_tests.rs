use super::*;

#[test]
fn closed_wire_scope_conversion_preserves_old_claims_and_exact_projection_carriers() {
    for source in 0..3 {
        for target in [Scope::App, Scope::Profile, Scope::Space] {
            if target == [Scope::App, Scope::Profile, Scope::Space][source as usize] {
                continue;
            }
            let f = closed_fixture(source, true);
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let original = images(&store);
            let cursors = saved_cursors(&store.db);
            let seeds = store
                .db
                .prepare(
                    "SELECT reconciled_payload FROM entity_cursors WHERE kind=4 ORDER BY identity",
                )
                .unwrap()
                .query_map([], |r| r.get::<_, Vec<u8>>(0))
                .unwrap()
                .map(|r| phi_core::pin_identity::Seed::new(r.unwrap()).unwrap())
                .collect::<Vec<_>>();
            let (choice, result) = choose(&mut store, target, 235);
            let apply = application(&choice, &result, 236);
            let done = store.execute_at(store.token(), &apply, date()).unwrap();
            assert!(
                matches!(done, Outcome::Changed(_)),
                "{source} -> {target:?}: {done:?}"
            );
            let converted = images(&store);
            assert_eq!(converted.len(), 4);
            for (id, image) in &original {
                assert_eq!(converted[id].original, image.original);
            }
            for image in converted
                .values()
                .filter(|i| !original.contains_key(i.row.as_str()))
            {
                let seed: crate::values::PinSeedValue = store
                    .db
                    .query_row(
                        "SELECT pin_projection_seed FROM tab_rows WHERE local_id=?",
                        [image.row.as_str()],
                        |r| r.get(0),
                    )
                    .unwrap();
                let source = seeds.iter().find(|s| s.key() == seed.0.key()).unwrap();
                assert_eq!(source, &seed.0);
                assert!(
                    store
                        .db
                        .query_row(
                            "SELECT NOT EXISTS(SELECT 1 FROM entity_cursors WHERE local_claim=?)",
                            [image.row.as_str()],
                            |r| r.get::<_, bool>(0)
                        )
                        .unwrap()
                );
            }
            assert_eq!(saved_cursors(&store.db), cursors);
            validate_local_subset(&store.db).unwrap();
            let before = f.scan();
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(
                store.execute_at(store.token(), &apply, date()).unwrap(),
                done
            );
            assert_eq!(f.scan().digest(), before.digest());
        }
    }
}

pub(super) fn saved_cursors(db: &Connection) -> Vec<Vec<rusqlite::types::Value>> {
    db.prepare("SELECT * FROM entity_cursors WHERE kind=4 ORDER BY identity")
        .unwrap()
        .query_map([], |r| {
            (0..r.as_ref().column_count()).map(|i| r.get(i)).collect()
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

pub(super) fn closed_fixture(scope: i64, pair: bool) -> Fixture {
    use rusqlite::types::Value;
    let f = super::super::super::cursors::established(scope, pair);
    let mut cursors = saved_cursors(&f.connection());
    f.connection().execute_batch("DELETE FROM entity_cursors WHERE kind=4; DELETE FROM profile_mappings; DELETE FROM space_mappings;").unwrap();
    {
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let mut choices = crate::data::pairing_review::Choices::default();
        choices.spaces.insert(
            SpaceRef::Space(LocalSpaceId::new("work".into()).unwrap()),
            phi_core::pairing::spaces::Assignment::AddAsNew,
        );
        let private = crate::data::tests::pairing_completion_tests::prepared_with_key(
            &mut store,
            choices,
            phi_core::keys::DevicePrivateKey::from_bytes(&[101; 32]).unwrap(),
        );
        store
            .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
            .unwrap();
        let proof = crate::data::tests::sync_tests::fresh(&mut store, &private);
        let round = crate::data::tests::sync_tests::begin(&mut store, &private, &proof);
        crate::data::tests::sync_tests::finish(
            &mut store,
            &round,
            &private,
            &crate::data::tests::sync_tests::page(b"scope", false, &[]),
        )
        .unwrap();
        let owner = crate::data::pins::wire_owner(&store.db, &super::super::super::owner(scope))
            .unwrap()
            .unwrap();
        for row in &mut cursors {
            let Value::Blob(payload) = &row[4] else {
                panic!("payload")
            };
            let mut entity = wire::PhiEntity::decode(payload).unwrap();
            let Some(wire::EntityKind::PinTab(pin)) = &mut entity.kind else {
                panic!("pin")
            };
            pin.owner = owner.clone();
            let key = phi_core::pin_identity::Key::from_entity(pin).unwrap();
            row[1] = Value::Blob(key.encode());
            row[4] = Value::Blob(entity.encode());
            row[5] = row[4].clone();
            row[6] = Value::Integer(3);
            row[7] = Value::Integer(3);
            row[12] = Value::Blob(key.owner_key().as_bytes().to_vec());
        }
        store
            .commit_lifecycle(|db| {
                for row in &cursors {
                    let marks = (1..=row.len())
                        .map(|i| format!("?{i}"))
                        .collect::<Vec<_>>()
                        .join(",");
                    db.execute(
                        &format!("INSERT INTO entity_cursors VALUES({marks})"),
                        rusqlite::params_from_iter(row),
                    )?;
                }
                Ok(())
            })
            .unwrap();
        validate_local_subset(&store.db).expect("synthetic closed cursor fixture");
    }
    f
}

#[test]
fn closed_wire_scope_keeps_claimed_target_backups_and_partner_waits_fenced() {
    for waiting in [false, true] {
        let f = closed_fixture(0, true);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let target = if waiting {
            store.commit_lifecycle(|db| {
                db.execute("UPDATE tab_rows SET split_partner=NULL WHERE row_kind=3",[])?;
                db.execute("UPDATE entity_cursors SET pending_partner_lineage=CAST(CASE local_claim WHEN 'pin-a' THEN 'other-ǆ' ELSE 'legacy-ǆ' END AS BLOB) WHERE kind=4",[])?;
                Ok(())
            }).unwrap();
            Scope::Profile
        } else {
            let (choice, result) = choose(&mut store, Scope::Profile, 235);
            assert!(matches!(
                store
                    .execute_at(store.token(), &application(&choice, &result, 236), date())
                    .unwrap(),
                Outcome::Changed(_)
            ));
            Scope::App
        };
        validate_local_subset(&store.db)
            .unwrap_or_else(|e| panic!("before choice, waiting={waiting}: {e:?}"));
        let (choice, result) = choose(&mut store, target, 237);
        let apply = application(&choice, &result, 238);
        let before = physical(&store.db);
        let cursors = saved_cursors(&store.db);
        let high = store.control.state().unwrap().high_water;
        let done = store.execute_at(store.token(), &apply, date()).unwrap();
        if waiting {
            assert!(matches!(
                done,
                Outcome::Rejected {
                    reason: Rejection::ScopeApplicationBlocked,
                    ..
                }
            ));
            assert_eq!(physical(&store.db), before);
        } else {
            // Slice 4b (kind-31 v23): old, the return to App was blocked by
            // the claimed App backups; new, the merged pair takes over both
            // backups' rows and live claims, the cursors unchanged.
            assert!(matches!(done, Outcome::Changed(_)), "{done:?}");
            assert_eq!(saved_cursors(&store.db), cursors);
            let app: Vec<String> = store
                .db
                .prepare("SELECT local_id FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0 ORDER BY local_id")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert_eq!(app, ["pin-a", "pin-b"]);
        }
        assert_eq!(store.control.state().unwrap().high_water, high);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            done
        );
    }
}

#[test]
fn closed_wire_scope_history_rejects_rehashed_claim_carrier_and_context_changes() {
    for corruption in 0..3 {
        let f = closed_fixture(0, true);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, result) = choose(&mut store, Scope::Profile, 235);
        assert!(matches!(
            store
                .execute_at(store.token(), &application(&choice, &result, 236), date())
                .unwrap(),
            Outcome::Changed(_)
        ));
        let mut raw: Vec<u8> = store
            .db
            .query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=31",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let prefix = b"phi-pin-repair-cursor-v1\0";
        let start = raw.windows(prefix.len()).position(|v| v == prefix).unwrap();
        match corruption {
            0 => {
                let at = start + raw[start..].windows(5).position(|v| v == b"pin-a").unwrap();
                // Changing both server ID and actual claim must not borrow an
                // unrelated or absent physical row, even with a fresh checksum.
                raw[at + 4] = b'z';
                let at = start + raw[start..].windows(5).position(|v| v == b"pin-a").unwrap();
                raw[at + 4] = b'z';
            }
            1 => {
                let at = start
                    + raw[start..]
                        .windows(2)
                        .position(|v| v == [0x78, 20])
                        .unwrap();
                raw[at + 1] = 23;
            }
            _ => {
                let at = start + prefix.len() + 4;
                let n = u64::from_be_bytes(raw[at..at + 8].try_into().unwrap()) as usize;
                let at = at + 8 + n;
                let epoch = i64::from_be_bytes(raw[at..at + 8].try_into().unwrap());
                raw[at..at + 8].copy_from_slice(&(epoch + 1).to_be_bytes());
            }
        }
        let digest: [u8; 32] = Sha256::digest(&raw).into();
        store
            .db
            .execute(
                "UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=31",
                params![raw, digest.as_slice()],
            )
            .unwrap();
        let before = f.scan();
        assert!(
            validate_local_subset(&store.db).is_err(),
            "corruption {corruption}"
        );
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err());
        assert_eq!(f.scan().digest(), before.digest());
    }
}

#[test]
fn closed_wire_scope_failure_boundaries_retain_associations_and_replay_one_receipt() {
    for failure in (0..=10).map(Failure::PinScope).chain([
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::PinScopeJournal,
        Failure::Commit,
    ]) {
        let f = closed_fixture(0, true);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, result) = choose(&mut store, Scope::Profile, 235);
        let apply = application(&choice, &result, 236);
        let before = f.scan();
        let cursors = saved_cursors(&store.db);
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
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        assert_eq!(saved_cursors(&store.db), cursors);
        assert_eq!(images(&store).len(), 4);
    }
}

#[test]
fn closed_wire_scope_process_exit_preserves_exact_associations() {
    for phase in ["uncommitted", "committed"] {
        let f = closed_fixture(0, true);
        let (apply, before, cursors) = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (choice, result) = choose(&mut store, Scope::Profile, 161);
            (
                application(&choice, &result, 162),
                f.scan(),
                saved_cursors(&store.db),
            )
        };
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "data::tests::pins::scope::conversion::actual_scope_conversion_crash_child",
                "--nocapture",
            ])
            .env("PHI_SCOPE_CRASH_DIR", &f.dir)
            .env("PHI_SCOPE_CRASH_PHASE", phase)
            .output()
            .unwrap();
        assert_eq!(
            child.status.code(),
            Some(if phase == "committed" { 72 } else { 71 }),
            "{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        if phase == "uncommitted" {
            assert_eq!(f.scan().digest(), before.digest());
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let current = f.scan();
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        if phase == "committed" {
            assert_eq!(f.scan().digest(), current.digest());
        }
        assert_eq!(saved_cursors(&store.db), cursors);
    }
}

#[test]
fn closed_wire_scope_seeds_survive_a_second_forward_conversion_and_later_edits() {
    let f = closed_fixture(0, true);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, result) = choose(&mut store, Scope::Profile, 235);
    let first = application(&choice, &result, 236);
    let first_done = store.execute_at(store.token(), &first, date()).unwrap();
    assert!(matches!(first_done, Outcome::Changed(_)));
    let (choice, result) = choose(&mut store, Scope::Space, 237);
    let second = application(&choice, &result, 238);
    assert!(matches!(
        store.execute_at(store.token(), &second, date()).unwrap(),
        Outcome::Changed(_)
    ));
    assert_eq!(images(&store).len(), 6);
    let id = phi_core::ids::generate_local_tab_id(store.token.store, choice.operation, 0);
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let edit = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([239; 16]),
        expected_revision: None,
        command: Command::EditPin(phi_core::pins::Edit {
            id: id.clone(),
            owner: super::super::super::owner(2),
            scope_generation: state.generation,
            title: Some("later scope edit".into()),
            url: None,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &edit, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let before = f.scan();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &first, date()).unwrap(),
        first_done
    );
    assert_eq!(f.scan().digest(), before.digest());
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT title FROM tab_rows WHERE local_id=?",
                [id.as_str()],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "later scope edit"
    );
}

#[test]
fn closed_wire_scope_uses_space_identity_after_an_inactive_backup_profile_rebind() {
    let f = closed_fixture(2, true);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, result) = choose(&mut store, Scope::Profile, 235);
    assert!(matches!(
        store
            .execute_at(store.token(), &application(&choice, &result, 236), date())
            .unwrap(),
        Outcome::Changed(_)
    ));
    // Native inactive Space backups keep their original Profile tags. The
    // current Space mapping still binds the same Space ID after a rebind.
    store
        .commit_lifecycle(|db| {
            db.execute(
                "INSERT INTO profiles VALUES('Other','other-guid',NULL,NULL,NULL,0,0,0)",
                [],
            )?;
            db.execute(
                "UPDATE spaces SET profile_id='Other' WHERE local_id='work'",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    validate_local_subset(&store.db).unwrap();
    let cursors = saved_cursors(&store.db);
    let before = images(&store);
    let (choice, result) = choose(&mut store, Scope::App, 237);
    let apply = application(&choice, &result, 238);
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::Changed(_)
    ));
    assert_eq!(saved_cursors(&store.db), cursors);
    assert_eq!(images(&store)["pin-a"].original, before["pin-a"].original);
    assert_eq!(images(&store)["pin-b"].original, before["pin-b"].original);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn historical_v4_scope_receipts_remain_readable_without_projection_retargeting() {
    // Rewrites a fresh record as an older body: a record written before
    // kind-31 v22, so the legacy writer order (A27, 2026-11-03) produces it.
    crate::data::tests::LEGACY_ORDINAL_ORDER.with(|o| o.set(true));
    let f = closed_fixture(0, true);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, result) = choose(&mut store, Scope::Profile, 235);
    let apply = application(&choice, &result, 236);
    let done = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(done, Outcome::Changed(_)));
    let mut raw: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=31",
            [],
            |r| r.get(0),
        )
        .unwrap();
    raw[..b"phi-pin-scope-conversion-v4\0".len()].copy_from_slice(b"phi-pin-scope-conversion-v4\0");
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    store.db.execute("UPDATE lifecycle_journals SET format_version=4,evidence=?,decision_digest=? WHERE kind=31",params![raw,digest.as_slice()]).unwrap();
    validate_local_subset(&store.db).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        done
    );
}
