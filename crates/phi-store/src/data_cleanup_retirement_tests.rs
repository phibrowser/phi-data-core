use super::*;
type PinState = (String, Vec<u8>, Option<String>, String, String);

fn paired(store: &mut Store<'_, '_>) -> (DevicePrivateKey, Outcome) {
    let private = pairing_completion_tests::prepared(store);
    let receipt = store
        .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
        .unwrap();
    (private, receipt)
}
fn ready(store: &mut Store<'_, '_>) {
    stage(store, Mode::Reconfigure);
    quiesce(store, operation());
}
fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}

#[test]
fn pin_wait_is_retained_as_local_projection_state_when_sync_metadata_retires() {
    use crate::values::PinSeedValue;
    let f = crate::data::tests::pins::cursors::waiting::waiting(0, false);
    let original: Vec<u8> = f
        .connection()
        .query_row(
            "SELECT reconciled_payload FROM entity_cursors WHERE kind=4",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    prepare_confirmed(&mut store);
    ready(&mut store);
    store.failure = Some(Failure::Commit);
    assert!(matches!(
        store.retire_local_sync_metadata(store.token(), operation()),
        Err(Error::CommitOutcomeUnknown)
    ));
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .retire_local_sync_metadata(store.token(), operation())
            .unwrap()
            .phase,
        Phase::LocallyRetired
    );
    let seed: PinSeedValue = store
        .db
        .query_row(
            "SELECT pin_projection_seed FROM tab_rows WHERE local_id='pin-a'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(seed.0.awaiting_partner());
    assert_eq!(seed.0.payload(), original);
    assert_eq!(
        count(
            &store.db,
            "SELECT count(*) FROM entity_cursors WHERE kind=4"
        ),
        0
    );
    assert!(store.db.query_row("SELECT split_partner IS NULL AND layout IS NULL FROM tab_rows WHERE local_id='pin-a'",[],|r|r.get::<_,bool>(0)).unwrap());
}

#[test]
fn local_retirement_clears_live_bindings_and_ciphertexts_but_preserves_history_and_browsing() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, receipt) = paired(&mut store);
    let clock = store.control.state().unwrap().high_water;
    let before = retained(&store.db);
    let old_digests:Vec<Vec<u8>>=store.db.prepare("SELECT decision_digest FROM lifecycle_journals WHERE kind IN(1,2,5,6) ORDER BY operation_uuid").unwrap().query_map([],|r|r.get(0)).unwrap().collect::<Result<_,_>>().unwrap();
    ready(&mut store);
    let result = store
        .retire_local_sync_metadata(store.token(), operation())
        .unwrap();
    assert_eq!(result.phase, Phase::LocallyRetired);
    assert_eq!(result.retired_revision, Some(header(&store.db).unwrap().0));
    assert_eq!(
        count(
            &store.db,
            "SELECT count(*) FROM lifecycle_journals WHERE stage=100"
        ),
        4
    );
    assert_eq!(count(&store.db, "SELECT count(*) FROM profile_mappings"), 0);
    assert_eq!(count(&store.db, "SELECT count(*) FROM sync_state"), 0);
    assert_eq!(count(&store.db, "SELECT count(*) FROM entity_cursors"), 0);
    assert_eq!(
        count(
            &store.db,
            "SELECT count(*) FROM tab_rows WHERE sync_uuid IS NOT NULL"
        ),
        0
    );
    let after = retained(&store.db);
    for (name, rows) in before {
        if ![
            "profile_mappings",
            "sync_state",
            "entity_cursors",
            "tab_rows",
        ]
        .contains(&name.as_str())
        {
            assert_eq!(
                after.iter().find(|(n, _)| n == &name).unwrap().1,
                rows,
                "{name}"
            );
        }
    }
    assert_eq!(title(&store.db), "é");
    assert_eq!(count(&store.db, "SELECT count(*) FROM tab_rows"), 2);
    let retired: Vec<Vec<u8>> = store
        .db
        .prepare("SELECT evidence FROM lifecycle_journals WHERE stage=100 ORDER BY operation_uuid")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for (bytes, digest) in retired.iter().zip(&old_digests) {
        assert!(bytes.windows(32).any(|b| b == digest));
    }
    assert!(
        store
            .inspect_registration(store.token(), registration())
            .is_err()
    );
    assert!(
        store
            .issue_device_status(store.token(), registration())
            .is_err()
    );
    assert_eq!(
        store
            .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
            .unwrap(),
        receipt
    );
    assert_eq!(store.control.state().unwrap().high_water, clock);
    assert_eq!(
        store
            .retire_local_sync_metadata(store.token(), operation())
            .unwrap(),
        result
    );
    let mut request = request(234, "after retirement");
    request.expected_revision = None;
    store.execute_at(store.token(), &request, date()).unwrap();
    assert!(matches!(
        store.stage_bootstrap(
            store.token(),
            registration_tests::bootstrap(),
            &phi_core::keys::bootstrap::Draft::generate(private.public_key().unwrap())
                .unwrap()
                .0
        ),
        Err(Error::RecoveryRequired)
    ));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(title(&store.db), "after retirement");
    assert_eq!(state(&store), result);
    assert_eq!(
        store
            .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
            .unwrap(),
        receipt
    );
}

#[test]
fn quiescence_is_exact_owner_bound_and_never_restored_as_a_volatile_permission() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    crate::data::tests::cleanup_tests::prepare_confirmed(&mut store);
    stage(&mut store, Mode::Reconfigure);
    assert!(
        store
            .retire_local_sync_metadata(store.token(), operation())
            .is_err()
    );
    let a = store
        .issue_cleanup_quiescence(store.token(), operation())
        .unwrap();
    assert!(
        store
            .finish_cleanup_quiescence(
                a,
                cleanup::QuiescenceResult::Quiesced {
                    reference: "foreign".into()
                }
            )
            .is_err()
    );
    assert!(
        store
            .retire_local_sync_metadata(store.token(), operation())
            .is_err()
    );
    quiesce(&mut store, operation());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(state(&store).phase, Phase::Quiesced);
    assert!(
        store
            .retire_local_sync_metadata(store.token(), operation())
            .is_err()
    );
    let a = store
        .issue_cleanup_quiescence(store.token(), operation())
        .unwrap();
    store
        .finish_cleanup_quiescence(a, cleanup::QuiescenceResult::Unavailable)
        .unwrap();
    assert!(
        store
            .retire_local_sync_metadata(store.token(), operation())
            .is_err()
    );
    quiesce(&mut store, operation());
    store
        .retire_local_sync_metadata(store.token(), operation())
        .unwrap();
}

#[test]
fn every_local_retirement_write_rolls_back_together_or_recovers_the_same_result() {
    let failures = [
        Failure::CleanupStage(0),
        Failure::CleanupStage(1),
        Failure::CleanupStage(2),
        Failure::CleanupJournal(0),
        Failure::CleanupJournal(1),
        Failure::CleanupJournal(2),
        Failure::CleanupJournal(3),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ];
    for failure in failures {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        paired(&mut store);
        ready(&mut store);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store
                .retire_local_sync_metadata(store.token(), operation())
                .is_err(),
            "{failure:?}"
        );
        store.failure = None;
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before);
            assert!(
                store
                    .retire_local_sync_metadata(store.token(), operation())
                    .is_err()
            );
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if failure != Failure::Commit {
            quiesce(&mut store, operation());
        }
        let result = store
            .retire_local_sync_metadata(store.token(), operation())
            .unwrap();
        assert_eq!(result.phase, Phase::LocallyRetired);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn all_pin_scopes_preserve_lineage_unknown_bytes_split_partners_assets_and_local_intents() {
    for scope in 0..=3 {
        let f = pins::cursors::established(scope, true);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        crate::data::tests::cleanup_tests::prepare_confirmed(&mut store);
        let payloads:Vec<(String,Vec<u8>)>=store.db.prepare("SELECT local_claim,server_payload FROM entity_cursors WHERE kind=4 ORDER BY local_claim").unwrap().query_map([],|r|Ok((r.get(0)?,r.get(1)?))).unwrap().collect::<Result<_,_>>().unwrap();
        let before:Vec<PinState>=store.db.prepare("SELECT local_id,pin_lineage,split_partner,title,url FROM tab_rows WHERE row_kind=3 ORDER BY local_id").unwrap().query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap().collect::<Result<_,_>>().unwrap();
        ready(&mut store);
        store
            .retire_local_sync_metadata(store.token(), operation())
            .unwrap();
        for (id, raw) in payloads {
            let seed: crate::values::PinSeedValue = store
                .db
                .query_row(
                    "SELECT pin_projection_seed FROM tab_rows WHERE local_id=?",
                    [id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(seed.0.payload(), raw);
        }
        let after:Vec<PinState>=store.db.prepare("SELECT local_id,pin_lineage,split_partner,title,url FROM tab_rows WHERE row_kind=3 ORDER BY local_id").unwrap().query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap().collect::<Result<_,_>>().unwrap();
        assert_eq!(after, before);
        assert_eq!(count(&store.db, "SELECT count(*) FROM tab_assets"), 2);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn native_reference_freezes_partial_cleanup_failures_that_the_new_sql_transaction_avoids() {
    let f: serde_json::Value =
        serde_json::from_str(include_str!("../../../compatibility/sync-cleanup.json")).unwrap();
    let rows = f["cases"].as_array().unwrap();
    assert_eq!(rows.len(), 26);
    let row = |failure: &str| {
        rows.iter()
            .find(|r| r["removing"] == true && r["failure"] == failure)
            .unwrap()
    };
    assert_eq!(row("revoke")["calls"], serde_json::json!(["revoke"]));
    assert_eq!(row("journal")["state"]["enrolled"], true);
    assert_eq!(row("mappings")["state"]["registration"], false);
    assert_eq!(row("mappings")["state"]["oldDevice"], false);
    assert_eq!(row("mappings")["state"]["profileMappings"], true);
    assert_eq!(row("account-switch")["state"]["bookmarkIDs"], false);
    assert!(row("account-switch")["defaults"].get("engine").is_some());
    assert_eq!(
        row("none")["defaults"],
        serde_json::json!({"preference":"local-value"})
    );
}

#[test]
fn quiescence_dispatch_and_acknowledgement_failures_require_new_host_proof() {
    for point in 0..2 {
        for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            crate::data::tests::cleanup_tests::prepare_confirmed(&mut store);
            stage(&mut store, Mode::Reconfigure);
            let a = if point == 1 {
                Some(
                    store
                        .issue_cleanup_quiescence(store.token(), operation())
                        .unwrap(),
                )
            } else {
                None
            };
            let before = f.scan();
            store.failure = Some(failure);
            if let Some(a) = a {
                let reference = a.cleanup().host_reference.clone().unwrap();
                assert!(
                    store
                        .finish_cleanup_quiescence(
                            a,
                            cleanup::QuiescenceResult::Quiesced { reference }
                        )
                        .is_err()
                );
            } else {
                assert!(
                    store
                        .issue_cleanup_quiescence(store.token(), operation())
                        .is_err()
                );
            }
            store.failure = None;
            if failure != Failure::Commit {
                assert_eq!(f.scan(), before);
            }
            assert!(
                store
                    .retire_local_sync_metadata(store.token(), operation())
                    .is_err()
            );
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            assert!(
                store
                    .retire_local_sync_metadata(store.token(), operation())
                    .is_err()
            );
            quiesce(&mut store, operation());
            store
                .retire_local_sync_metadata(store.token(), operation())
                .unwrap();
        }
    }
}

#[test]
fn retired_journal_corruption_or_missing_dependencies_refuse_mount_without_repairing_history() {
    for change in [
        "format_version=2",
        "stage=4",
        "security_generation=1",
        "target_identity=x'00'",
        "public_key_identity=zeroblob(32)",
        "expected_revision=0",
        "request_id='old-request'",
        "secret_reference='secret'",
        "attempt_count=1",
        "outcome=2",
        "decision_digest=zeroblob(32)",
        "evidence=cast(evidence||x'00' AS BLOB)",
        "kind=8",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        paired(&mut store);
        ready(&mut store);
        store
            .retire_local_sync_metadata(store.token(), operation())
            .unwrap();
        drop(store);
        let db = f.connection();
        db.execute_batch(&format!("UPDATE lifecycle_journals SET {change} WHERE kind=2; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1")).unwrap();
        drop(db);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{change}");
        assert_eq!(f.scan(), before);
    }
    for kind in [1, 6, 10] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        paired(&mut store);
        ready(&mut store);
        store
            .retire_local_sync_metadata(store.token(), operation())
            .unwrap();
        drop(store);
        let db = f.connection();
        db.execute("DELETE FROM lifecycle_journals WHERE kind=?", [kind])
            .unwrap();
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
        drop(db);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err());
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn retirement_crash_child() {
    let Ok(path) = std::env::var("PHI_RETIREMENT_DATA") else {
        return;
    };
    let path = PathBuf::from(path);
    let mut lock = locking::AccountLock::acquire(path.parent().unwrap()).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    quiesce(&mut store, operation());
    if std::env::var("PHI_RETIREMENT_POINT").unwrap() == "before_commit" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(74) }))
            .unwrap();
    }
    store
        .retire_local_sync_metadata(store.token(), operation())
        .unwrap();
    std::process::exit(75);
}

#[test]
fn process_exit_never_leaves_mappings_cleared_with_live_credentials_or_lost_receipts() {
    for point in ["before_commit", "before_ack"] {
        let f = Fixture::new();
        {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            paired(&mut store);
            stage(&mut store, Mode::Reconfigure);
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "data::tests::cleanup_tests::retirement_tests::retirement_crash_child",
                "--nocapture",
            ])
            .env("PHI_RETIREMENT_DATA", &f.path)
            .env("PHI_RETIREMENT_POINT", point)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(if point == "before_commit" { 74 } else { 75 }),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(count(&store.db, "SELECT count(*) FROM command_receipts"), 1);
        if point == "before_commit" {
            assert_eq!(count(&store.db, "SELECT count(*) FROM profile_mappings"), 1);
            assert_eq!(
                count(
                    &store.db,
                    "SELECT count(*) FROM lifecycle_journals WHERE stage=100"
                ),
                0
            );
            quiesce(&mut store, operation());
        }
        let before = header(&store.db).unwrap();
        store
            .retire_local_sync_metadata(store.token(), operation())
            .unwrap();
        if point == "before_ack" {
            assert_eq!(header(&store.db).unwrap(), before);
        }
        assert_eq!(count(&store.db, "SELECT count(*) FROM profile_mappings"), 0);
        assert_eq!(
            count(
                &store.db,
                "SELECT count(*) FROM lifecycle_journals WHERE stage=100"
            ),
            4
        );
    }
}
