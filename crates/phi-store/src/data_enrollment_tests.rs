use super::*;
use crate::data::enrollment::{CreateResult, Phase};
use phi_core::keys::{
    DevicePrivateKey, RecoveryEntropy, SecretText,
    bootstrap::{AccountEnvelope, Draft, KDF_VERSION},
    recovery,
};

fn operation() -> OperationId {
    OperationId::from_bytes([190; 16])
}
fn materials() -> (DevicePrivateKey, Draft, SecretText) {
    let private = DevicePrivateKey::from_bytes(&[91; 32]).unwrap();
    let (draft, code) = Draft::generate(private.public_key().unwrap()).unwrap();
    (private, draft, code)
}
fn account(draft: &Draft) -> AccountEnvelope {
    AccountEnvelope {
        kdf_version: KDF_VERSION.into(),
        salt: draft.salt().to_vec(),
        recovery_envelope: draft.recovery_envelope().to_vec(),
    }
}
fn created(store: &mut Store<'_, '_>, draft: &Draft) {
    store
        .stage_bootstrap(store.token(), operation(), draft)
        .unwrap();
    let attempt = store
        .issue_bootstrap_create(store.token(), operation())
        .unwrap();
    store
        .finish_bootstrap_create(attempt, CreateResult::Created)
        .unwrap();
}
fn state(store: &Store<'_, '_>) -> enrollment::Bootstrap {
    store
        .inspect_bootstrap(store.token(), operation())
        .unwrap()
        .unwrap()
}

#[test]
fn creation_requires_durable_pending_state_and_confirmation_requires_actual_reentry() {
    let f = Fixture::new();
    let (private, draft, code) = materials();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(matches!(
        store.issue_bootstrap_create(store.token(), operation()),
        Err(Error::RecoveryRequired)
    ));
    let pending = store
        .stage_bootstrap(store.token(), operation(), &draft)
        .unwrap();
    assert!(pending.requires_recovery_confirmation());
    assert_eq!(
        store
            .stage_bootstrap(store.token(), operation(), &draft)
            .unwrap(),
        pending
    );
    assert_eq!(header(&store.db).unwrap(), (1, 2));
    assert!(matches!(
        store.confirm_bootstrap_recovery(store.token(), operation(), code.expose(), &private),
        Err(Error::RecoveryRequired)
    ));
    let attempt = store
        .issue_bootstrap_create(store.token(), operation())
        .unwrap();
    assert_eq!(attempt.draft(), &draft);
    assert_eq!(state(&store).phase, Phase::CreationUncertain);
    assert!(matches!(
        store.issue_bootstrap_create(store.token(), operation()),
        Err(Error::RecoveryRequired)
    ));
    store
        .finish_bootstrap_create(attempt, CreateResult::Created)
        .unwrap();
    let before = f.scan().digest();
    let wrong = recovery::encode(&RecoveryEntropy::from_bytes(&[23; 16]).unwrap());
    assert!(
        store
            .confirm_bootstrap_recovery(store.token(), operation(), wrong.expose(), &private)
            .is_err()
    );
    assert!(
        store
            .confirm_bootstrap_recovery(
                store.token(),
                operation(),
                code.expose(),
                &DevicePrivateKey::from_bytes(&[92; 32]).unwrap()
            )
            .is_err()
    );
    assert_eq!(f.scan().digest(), before);
    let ark = store
        .confirm_bootstrap_recovery(store.token(), operation(), code.expose(), &private)
        .unwrap();
    assert!(!state(&store).requires_recovery_confirmation());
    assert_eq!(header(&store.db).unwrap(), (4, 5));
    let high_water = store.control.state().unwrap().high_water;
    assert_eq!(high_water, 50);
    let before = f.scan().digest();
    store
        .confirm_bootstrap_recovery(store.token(), operation(), code.expose(), &private)
        .unwrap();
    assert_eq!(f.scan().digest(), before);
    for secret in [
        code.expose().as_bytes(),
        ark.expose().as_slice(),
        private.expose().as_slice(),
    ] {
        for path in [&f.path, &f.path.with_file_name("data.sqlite-wal")] {
            if let Ok(bytes) = fs::read(path) {
                assert!(!bytes.windows(secret.len()).any(|w| w == secret));
            }
        }
    }
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM sync_state", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM host_effects", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert!(!state(&store).requires_recovery_confirmation());
}

#[test]
fn the_current_bootstrap_is_found_without_its_operation_id() {
    let f = Fixture::new();
    let (_, draft, _) = materials();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(store.current_bootstrap(store.token()).unwrap(), None);
    let before = f.scan().digest();
    store
        .stage_bootstrap(store.token(), operation(), &draft)
        .unwrap();
    let staged = f.scan().digest();
    assert_ne!(staged, before);
    assert_eq!(
        store.current_bootstrap(store.token()).unwrap(),
        Some(state(&store))
    );
    assert_eq!(state(&store).phase, Phase::Prepared);
    store
        .issue_bootstrap_create(store.token(), operation())
        .unwrap();
    drop(store);
    // A new mount finds the same operation with what it reached, and the
    // reading writes nothing.
    let store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan().digest();
    let current = store.current_bootstrap(store.token()).unwrap().unwrap();
    assert_eq!(current.operation, operation());
    assert_eq!(current.phase, Phase::CreationUncertain);
    assert_eq!(current.draft, draft);
    assert_eq!(f.scan().digest(), before);
    // A retired journal is no bootstrap of the store.
    store
        .db
        .execute("UPDATE lifecycle_journals SET stage=100", [])
        .unwrap();
    assert_eq!(store.current_bootstrap(store.token()).unwrap(), None);
}

#[test]
fn lost_create_reopens_to_lookup_and_late_callbacks_cannot_change_the_new_attempt() {
    let f = Fixture::new();
    let (_, draft, _) = materials();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store
        .stage_bootstrap(store.token(), operation(), &draft)
        .unwrap();
    let old = store
        .issue_bootstrap_create(store.token(), operation())
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(state(&store).phase, Phase::CreationUncertain);
    assert!(matches!(
        store.finish_bootstrap_create(old, CreateResult::Created),
        Err(Error::StaleSession)
    ));
    let first = store
        .issue_bootstrap_lookup(store.token(), operation())
        .unwrap();
    let second = store
        .issue_bootstrap_lookup(store.token(), operation())
        .unwrap();
    assert!(matches!(
        store.finish_bootstrap_lookup(first, None),
        Err(Error::StaleSession)
    ));
    store
        .finish_bootstrap_lookup(second, Some(&account(&draft)))
        .unwrap();
    assert_eq!(state(&store).phase, Phase::RecoveryRequired);
    assert_eq!(state(&store).draft, draft);
}

#[test]
fn create_only_fake_service_handles_absence_retry_competition_and_lost_response() {
    // Mirrors pinned CreateAccountKeyState's ON CONFLICT DO NOTHING. This is a
    // synthetic transport schedule, not a deployed PostgreSQL/service test.
    for competing in [false, true] {
        let f = Fixture::new();
        let (_, draft, _) = materials();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        store
            .stage_bootstrap(store.token(), operation(), &draft)
            .unwrap();
        let first = store
            .issue_bootstrap_create(store.token(), operation())
            .unwrap();
        let lookup = store
            .issue_bootstrap_lookup(store.token(), operation())
            .unwrap();
        store.finish_bootstrap_lookup(lookup, None).unwrap();
        assert_eq!(state(&store).phase, Phase::ExactRetryReady);
        let retry = store
            .issue_bootstrap_create(store.token(), operation())
            .unwrap();
        assert_eq!(
            retry.draft(),
            first.draft(),
            "No new salt, ARK, entropy or ciphertext on retry"
        );
        let mut server = if competing {
            Some(account(&materials().1))
        } else {
            None
        };
        let initial_server = server.clone();
        // Original PUT arrives after the absence GET. Retry cannot overwrite it.
        server.get_or_insert_with(|| account(first.draft()));
        let server_after_first = server.clone();
        server.get_or_insert_with(|| account(retry.draft()));
        assert_eq!(server, server_after_first);
        if competing {
            assert_eq!(server, initial_server);
        }
        assert!(matches!(
            store.finish_bootstrap_create(first, CreateResult::Created),
            Err(Error::StaleSession)
        ));
        store
            .finish_bootstrap_create(retry, CreateResult::AlreadyExists)
            .unwrap();
        let lookup = store
            .issue_bootstrap_lookup(store.token(), operation())
            .unwrap();
        store
            .finish_bootstrap_lookup(lookup, server.as_ref())
            .unwrap();
        assert_eq!(
            state(&store).phase,
            if competing {
                Phase::JoinRequired
            } else {
                Phase::RecoveryRequired
            }
        );
        assert!(state(&store).requires_recovery_confirmation());
        assert!(matches!(
            store.stage_bootstrap(
                store.token(),
                OperationId::from_bytes([191; 16]),
                &materials().1
            ),
            Err(Error::RecoveryRequired)
        ));
    }
}

#[test]
fn failed_confirmation_matches_native_save_gate_and_commit_loss_recovers_without_key_output() {
    let native: serde_json::Value =
        serde_json::from_str(include_str!("../../../compatibility/enrollment.json")).unwrap();
    let expected = &native["confirmation"][1];
    assert_eq!(expected["failed_clear"], true);
    for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
        let f = Fixture::new();
        let (private, draft, code) = materials();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        created(&mut store, &draft);
        let before = f.scan().digest();
        store.failure = Some(failure);
        assert!(
            store
                .confirm_bootstrap_recovery(store.token(), operation(), code.expose(), &private)
                .is_err()
        );
        if failure == Failure::Commit {
            assert!(matches!(
                store.inspect_bootstrap(store.token(), operation()),
                Err(Error::Fenced)
            ));
        } else {
            assert_eq!(
                state(&store).requires_recovery_confirmation(),
                expected["requires_confirmation"].as_bool().unwrap()
            );
            assert_eq!(f.scan().digest(), before);
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            state(&store).requires_recovery_confirmation(),
            failure != Failure::Commit
        );
        store
            .confirm_bootstrap_recovery(store.token(), operation(), code.expose(), &private)
            .unwrap();
        assert!(!state(&store).requires_recovery_confirmation());
    }
}

#[test]
fn every_persistence_boundary_rolls_back_or_reopens_without_reissuing_side_effects() {
    for step in 0..5 {
        for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
            let f = Fixture::new();
            let (_, draft, _) = materials();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            if step > 0 {
                store
                    .stage_bootstrap(store.token(), operation(), &draft)
                    .unwrap();
            }
            let attempt = if step > 1 {
                Some(
                    store
                        .issue_bootstrap_create(store.token(), operation())
                        .unwrap(),
                )
            } else {
                None
            };
            let lookup = if step == 3 {
                Some(
                    store
                        .issue_bootstrap_lookup(store.token(), operation())
                        .unwrap(),
                )
            } else {
                None
            };
            let before = f.scan().digest();
            store.failure = Some(failure);
            let result = match step {
                0 => store
                    .stage_bootstrap(store.token(), operation(), &draft)
                    .map(|_| ()),
                1 => store
                    .issue_bootstrap_create(store.token(), operation())
                    .map(|_| ()),
                2 => store
                    .finish_bootstrap_create(attempt.unwrap(), CreateResult::Created)
                    .map(|_| ()),
                3 => store
                    .finish_bootstrap_lookup(lookup.unwrap(), Some(&account(&draft)))
                    .map(|_| ()),
                _ => store
                    .issue_bootstrap_lookup(store.token(), operation())
                    .map(|_| ()),
            };
            assert!(result.is_err());
            if failure != Failure::Commit {
                assert_eq!(f.scan().digest(), before);
            }
            drop(store);
            let store = Store::open(&mut control, &f.path).unwrap();
            let after = store.inspect_bootstrap(store.token(), operation()).unwrap();
            let expected = if failure == Failure::Commit {
                Some(
                    [
                        Phase::Prepared,
                        Phase::CreationUncertain,
                        Phase::RecoveryRequired,
                        Phase::RecoveryRequired,
                        Phase::CreationUncertain,
                    ][step],
                )
            } else {
                [
                    None,
                    Some(Phase::Prepared),
                    Some(Phase::CreationUncertain),
                    Some(Phase::CreationUncertain),
                    Some(Phase::CreationUncertain),
                ][step]
            };
            assert_eq!(after.map(|v| v.phase), expected);
        }
    }
}

#[test]
fn account_tokens_operation_reuse_and_malformed_journals_fail_closed() {
    let f = Fixture::new();
    let other = Fixture::new_named("other");
    let (_, draft, _) = materials();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let mut other_lock = locking::AccountLock::acquire(&other.dir).unwrap();
    let mut other_control = ControlStore::open(&mut other_lock, &other.identity).unwrap();
    let other_store = Store::open(&mut other_control, &other.path).unwrap();
    assert!(matches!(
        store.stage_bootstrap(other_store.token(), operation(), &draft),
        Err(Error::StaleSession)
    ));
    store
        .stage_bootstrap(store.token(), operation(), &draft)
        .unwrap();
    assert!(matches!(
        store.stage_bootstrap(store.token(), operation(), &materials().1),
        Err(Error::OperationIdConflict)
    ));
    assert!(matches!(
        store.execute_at(store.token(), &request(190, "x"), date()),
        Err(Error::OperationIdConflict)
    ));
    drop(store);
    for sql in [
        "UPDATE lifecycle_journals SET kind=99",
        "UPDATE lifecycle_journals SET format_version=2",
        "UPDATE lifecycle_journals SET stage=99",
        "UPDATE lifecycle_journals SET public_key_identity=X'00'",
        "UPDATE lifecycle_journals SET secret_reference='forbidden'",
        "UPDATE lifecycle_journals SET request_id='unexpected'",
        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32)",
        "UPDATE lifecycle_journals SET outcome=1",
        "UPDATE lifecycle_journals SET enrollment_epoch=2",
        "UPDATE lifecycle_journals SET security_generation=1",
    ] {
        let db = f.connection();
        let backup: Vec<u8> = db
            .query_row("SELECT evidence FROM lifecycle_journals", [], |r| r.get(0))
            .unwrap();
        let digest: Vec<u8> = db
            .query_row("SELECT decision_digest FROM lifecycle_journals", [], |r| {
                r.get(0)
            })
            .unwrap();
        db.execute_batch(sql).unwrap();
        let before = f.scan().digest();
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(f.scan().digest(), before);
        db.execute("UPDATE lifecycle_journals SET kind=1,format_version=1,stage=1,enrollment_epoch=1,security_generation=0,target_identity=?,public_key_identity=?,secret_reference=NULL,request_id=NULL,decision_digest=?,outcome=NULL,evidence=?",
            params![draft.device().id().as_bytes(),draft.device().as_bytes().as_slice(),digest,backup]).unwrap();
    }
}

#[test]
fn sqlite_abort_preserves_confirmation_requirement() {
    let f = Fixture::new();
    let (private, draft, code) = materials();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    created(&mut store, &draft);
    let before = f.scan().digest();
    store.db.commit_hook(Some(|| true)).unwrap();
    assert!(matches!(
        store.confirm_bootstrap_recovery(store.token(), operation(), code.expose(), &private),
        Err(Error::CommitOutcomeUnknown)
    ));
    drop(store);
    assert_eq!(f.scan().digest(), before);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert!(state(&store).requires_recovery_confirmation());
}

#[test]
fn unsupported_account_crypto_and_unknown_transport_never_confirm_or_replace_the_draft() {
    for different in ["version", "salt", "envelope"] {
        let f = Fixture::new();
        let (private, draft, code) = materials();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        store
            .stage_bootstrap(store.token(), operation(), &draft)
            .unwrap();
        let attempt = store
            .issue_bootstrap_create(store.token(), operation())
            .unwrap();
        store
            .finish_bootstrap_create(attempt, CreateResult::Unknown)
            .unwrap();
        assert_eq!(state(&store).phase, Phase::CreationUncertain);
        let mut response = account(&draft);
        match different {
            "version" => response.kdf_version = "future".into(),
            "salt" => response.salt[0] ^= 1,
            _ => response.recovery_envelope[1] ^= 1,
        }
        let lookup = store
            .issue_bootstrap_lookup(store.token(), operation())
            .unwrap();
        store
            .finish_bootstrap_lookup(lookup, Some(&response))
            .unwrap();
        assert_eq!(state(&store).phase, Phase::JoinRequired);
        assert!(matches!(
            store.confirm_bootstrap_recovery(store.token(), operation(), code.expose(), &private),
            Err(Error::RecoveryRequired)
        ));
        assert_eq!(state(&store).draft, draft);
    }
}

#[test]
fn completed_command_ids_and_independently_valid_stage_corruption_are_refused() {
    let f = Fixture::new();
    let (_, draft, _) = materials();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store
        .execute_at(store.token(), &request(189, "x"), date())
        .unwrap();
    assert!(matches!(
        store.stage_bootstrap(store.token(), OperationId::from_bytes([189; 16]), &draft),
        Err(Error::OperationIdConflict)
    ));
    created(&mut store, &draft);
    drop(store);
    // Both phase/outcome are independently valid but were never committed by
    // code verification. The retained transition digest must bind them together.
    f.connection()
        .execute_batch("UPDATE lifecycle_journals SET stage=4,outcome=1")
        .unwrap();
    let before = f.scan().digest();
    assert!(matches!(
        Store::open(&mut control, &f.path),
        Err(Error::InvalidData)
    ));
    assert_eq!(f.scan().digest(), before);
}

#[test]
fn bootstrap_crash_child() {
    let Ok(path) = std::env::var("PHI_BOOTSTRAP_CRASH_DATA") else {
        return;
    };
    let path = PathBuf::from(path);
    let mut lock = locking::AccountLock::acquire(path.parent().unwrap()).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    if std::env::var("PHI_BOOTSTRAP_CRASH_PHASE").unwrap() == "before_commit" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(71) }))
            .unwrap();
    }
    store
        .issue_bootstrap_create(store.token(), operation())
        .unwrap();
    std::process::exit(72);
}

#[test]
fn process_exit_at_dispatch_commit_never_forgets_a_possible_remote_create() {
    for phase in ["before_commit", "before_ack"] {
        let f = Fixture::new();
        let (_, draft, _) = materials();
        {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            store
                .stage_bootstrap(store.token(), operation(), &draft)
                .unwrap();
        }
        let before = f.scan().digest();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "data::tests::enrollment_tests::bootstrap_crash_child",
                "--nocapture",
            ])
            .env("PHI_BOOTSTRAP_CRASH_DATA", &f.path)
            .env("PHI_BOOTSTRAP_CRASH_PHASE", phase)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(if phase == "before_commit" { 71 } else { 72 }),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            state(&store).phase,
            if phase == "before_commit" {
                Phase::Prepared
            } else {
                Phase::CreationUncertain
            }
        );
        if phase == "before_commit" {
            assert_eq!(f.scan().digest(), before);
        }
    }
}
