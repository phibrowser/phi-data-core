//! Recovery of the exact received decision, without a replacement local edit.
use super::*;

#[test]
fn remote_scope_process_exit_child() {
    let Ok(dir) = std::env::var("PHI_REMOTE_SCOPE_CRASH_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    let phase = std::env::var("PHI_REMOTE_SCOPE_CRASH_PHASE").unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut lock = locking::AccountLock::acquire(&dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let path = dir.join("data.sqlite");
    let mut store = Store::open(&mut control, &path).unwrap();
    let private = DevicePrivateKey::from_bytes(&[101; 32]).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    let raw = payload([("PhiPinnedTabScope", SettingValue::string("app", 100))]);
    let response = page(b"remote-scope-process", false, &[incoming(1, &raw)]);
    let attempt = store.issue_sync_pull(store.token(), &h).unwrap();
    fs::write(
        dir.join("before-scope.digest"),
        verification::scan(&path, &snapshot::Control::default(), |_| {})
            .unwrap()
            .digest(),
    )
    .unwrap();
    if phase == "uncommitted" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(71) }))
            .unwrap();
    }
    let now = store.sync_session.observed_time();
    store
        .finish_sync_pull(
            attempt,
            HttpResponse {
                headers: &[],
                received: ReceivedAt {
                    wall_ms: 1000,
                    monotonic_ms: now,
                },
                status: 200,
                body: &response,
            },
            &private,
        )
        .unwrap();
    std::process::exit(72);
}

#[test]
fn process_exit_recovers_remote_decision_and_marker_as_one_commit() {
    for phase in ["uncommitted", "committed"] {
        let f = Fixture::new();
        {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            paired(&mut store);
        }
        let child=std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","data::tests::sync_tests::settings_tests::publish_tests::scope_settings_tests::remote_tests::recovery::remote_scope_process_exit_child","--nocapture"])
            .env("PHI_REMOTE_SCOPE_CRASH_DIR",&f.dir).env("PHI_REMOTE_SCOPE_CRASH_PHASE",phase).output().unwrap();
        assert_eq!(
            child.status.code(),
            Some(if phase == "uncommitted" { 71 } else { 72 }),
            "{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        if phase == "uncommitted" {
            assert_eq!(
                f.scan().digest().as_slice(),
                fs::read(f.dir.join("before-scope.digest")).unwrap()
            );
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM lifecycle_journals WHERE kind=33",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            i64::from(phase == "committed")
        );
        let private = DevicePrivateKey::from_bytes(&[101; 32]).unwrap();
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        let raw = payload([("PhiPinnedTabScope", SettingValue::string("app", 100))]);
        let entries = if phase == "committed" {
            vec![]
        } else {
            vec![incoming(1, &raw)]
        };
        finish(&mut store, &h, &private, &page(b"restart", false, &entries)).unwrap();
        assert_eq!(cursor(&store).1, raw);
        apply_pending(&mut store, 176);
        assert_eq!(
            store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .actual,
            Scope::App
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn remote_decision_missing_links_and_rehashed_wrong_winners_refuse_mount() {
    for corruption in 0..8 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (choice, _) = change(&mut store, Scope::App, 171);
        let stamp = value(&store, "PhiPinnedTabScope").updated_at_ms + 1;
        let h = begin(&mut store, &private, &proof);
        let raw = payload([("PhiPinnedTabScope", SettingValue::string("app", stamp))]);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"proof", false, &[incoming(1, &raw)]),
        )
        .unwrap();
        if corruption == 6 {
            apply_pending(&mut store, 176);
        }
        match corruption {
            0 | 6 => {
                store
                    .db
                    .execute("DELETE FROM lifecycle_journals WHERE kind=33", [])
                    .unwrap();
            }
            1 => {
                store.db.execute("UPDATE lifecycle_journals SET expected_revision=expected_revision+1 WHERE kind=33",[]).unwrap();
            }
            2 => {
                store
                    .db
                    .execute(
                        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=33",
                        [],
                    )
                    .unwrap();
            }
            3 => {
                store.db.execute("UPDATE lifecycle_journals SET enrollment_epoch=enrollment_epoch+1 WHERE kind=33",[]).unwrap();
            }
            4 => {
                store
                    .db
                    .execute(
                        "DELETE FROM command_receipts WHERE operation_uuid=?",
                        [choice.operation.as_bytes().as_slice()],
                    )
                    .unwrap();
            }
            5 => {
                store.db.execute("UPDATE command_receipts SET command_digest=zeroblob(32) WHERE operation_uuid=?",[choice.operation.as_bytes().as_slice()]).unwrap();
            }
            7 => {
                let mut evidence: Vec<u8> = store
                    .db
                    .query_row(
                        "SELECT evidence FROM lifecycle_journals WHERE kind=33",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                let winner = SettingValue::string("app", stamp).encode();
                assert!(evidence.ends_with(&winner));
                let wrong = SettingValue::string("app", stamp + 1).encode();
                assert_eq!(winner.len(), wrong.len());
                let offset = evidence.len() - winner.len();
                evidence[offset..].copy_from_slice(&wrong);
                let digest: [u8; 32] = Sha256::digest(&evidence).into();
                let mut hash = Sha256::new();
                hash.update(b"phi-pin-scope-remote-operation-v1\0");
                hash.update(&evidence);
                let id: [u8; 32] = hash.finalize().into();
                store.db.execute("UPDATE lifecycle_journals SET operation_uuid=?,evidence=?,decision_digest=? WHERE kind=33",params![&id[..16],evidence,digest.as_slice()]).unwrap();
                store
                    .db
                    .execute(
                        "UPDATE data_settings SET pending_scope_operation=?",
                        [&id[..16]],
                    )
                    .unwrap();
            }
            _ => unreachable!(),
        }
        let before = f.scan();
        drop(store);
        assert!(
            Store::open(&mut control, &f.path).is_err(),
            "corruption {corruption}"
        );
        assert_eq!(f.scan(), before, "corruption {corruption}");
    }
}

#[test]
fn remote_pending_proof_survives_account_metadata_retirement() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    let raw = payload([("PhiPinnedTabScope", SettingValue::string("app", 100))]);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"retained-proof", false, &[incoming(1, &raw)]),
    )
    .unwrap();
    let state = store.inspect_pin_scope(store.token()).unwrap();
    let evidence: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=33",
            [],
            |r| r.get(0),
        )
        .unwrap();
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
    assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), state);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=33",
                [],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        evidence
    );
}

#[test]
fn old_uncertain_settings_ack_preserves_a_newer_remote_decision_after_pull_and_restart() {
    for restart in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        convert(&mut store, Scope::App);
        let h = start(&mut store, &private, &proof);
        let attempt = issue(&mut store, &h, &private, 181);
        let original = journal(&store, 181).artifact.into_record();
        let exact = attempt.body().to_vec();
        assert_eq!(
            store
                .finish_sync_commit(
                    attempt,
                    HttpResponse {
                        headers: &[],
                        received: ReceivedAt {
                            wall_ms: 0,
                            monotonic_ms: 0
                        },
                        status: 500,
                        body: &[]
                    }
                )
                .unwrap(),
            publish::Progress::RetryLater
        );
        let stamp = value(&store, "PhiPinnedTabScope").updated_at_ms + 1;
        let remote = payload([("PhiPinnedTabScope", SettingValue::string("space", stamp))]);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"new-peer-choice", false, &[incoming(3, &remote)]),
        )
        .unwrap();
        let before = store.inspect_pin_scope(store.token()).unwrap();
        assert_eq!(before.as_ref().unwrap().desired, Scope::Space);
        let h = if restart {
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
            let proof = fresh(&mut store, &private);
            start(&mut store, &private, &proof)
        } else {
            h
        };
        let attempt = issue(&mut store, &h, &private, 182);
        assert_eq!(attempt.body(), exact);
        assert_eq!(journal(&store, 181).artifact.record(), &original);
        let server: String = store
            .db
            .query_row(
                "SELECT server_id FROM entity_cursors WHERE kind=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        // The delayed acceptance predates the already observed peer version 3.
        complete(&mut store, attempt, 1, &server, 2);
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), before);
        assert_eq!(cursor(&store).1, remote);
        assert_eq!(
            value(&store, "PhiPinnedTabScope"),
            SettingValue::string("space", stamp)
        );
        assert!(!scope_pending(&store));
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), before);
    }
}
