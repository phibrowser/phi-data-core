use super::*;
use crate::data::cleanup::{Artifact, ArtifactResult, ArtifactState, Attempt};

fn retired(store: &mut Store<'_, '_>) -> Cleanup {
    let private = pairing_completion_tests::prepared(store);
    store
        .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
        .unwrap();
    stage(store, Mode::Reconfigure);
    quiesce(store, operation());
    store
        .retire_local_sync_metadata(store.token(), operation())
        .unwrap()
}

// Files and a durable barrier live outside SQLite, so rollback cannot undo them.
struct Host {
    directory: std::path::PathBuf,
    state: ArtifactState,
}
impl Host {
    fn new(root: &std::path::Path, c: &Cleanup) -> Self {
        let host = Self::reopen(root, c);
        let directory = &host.directory;
        fs::create_dir(directory).unwrap();
        fs::write(directory.join("barrier"), host.state.reference.as_bytes()).unwrap();
        fs::write(directory.join("local-preference-values"), b"keep").unwrap();
        fs::write(directory.join("login"), b"keep").unwrap();
        for k in Artifact::ALL {
            fs::write(directory.join(format!("{k:?}")), b"stale").unwrap();
        }
        host
    }
    fn reopen(root: &std::path::Path, c: &Cleanup) -> Self {
        let directory = root.join("cleanup-host");
        let state = ArtifactState {
            reference: c.host_reference.clone().unwrap(),
            enrollment_epoch: c.enrollment_epoch,
            retired_revision: c.retired_revision.unwrap(),
            manifest_version: 1,
            quiesced: true,
            receipt: false,
            removed: Vec::new(),
        };
        Self { directory, state }
    }
    fn observation(&self) -> ArtifactState {
        let mut s = self.state.clone();
        s.quiesced = fs::read(self.directory.join("barrier")).ok().as_deref()
            == Some(s.reference.as_bytes());
        s.receipt = self.directory.join("receipt").exists();
        s.removed = Artifact::ALL
            .into_iter()
            .filter(|k| s.receipt || !self.directory.join(format!("{k:?}")).exists())
            .collect();
        s
    }
    fn clear(&self, a: &Attempt, count: usize) -> ArtifactState {
        assert_eq!(
            a.cleanup().host_reference.as_deref(),
            Some(self.state.reference.as_str())
        );
        assert_eq!(
            a.cleanup().retired_revision,
            Some(self.state.retired_revision)
        );
        assert!(self.observation().quiesced);
        if self.observation().receipt {
            return self.observation();
        }
        for k in Artifact::ALL.into_iter().take(count) {
            let p = self.directory.join(format!("{k:?}"));
            if p.exists() {
                fs::remove_file(p).unwrap();
            }
        }
        if self.observation().removed.len() == Artifact::ALL.len() {
            fs::write(self.directory.join("receipt"), b"durable").unwrap();
        }
        self.observation()
    }
    fn lookup(&self, store: &mut Store<'_, '_>) -> Cleanup {
        let a = store
            .issue_cleanup_artifact_lookup(store.token(), operation())
            .unwrap();
        store
            .finish_cleanup_artifacts(a, ArtifactResult::State(self.observation()))
            .unwrap()
    }
    fn assert_preserved(&self) {
        for name in ["local-preference-values", "login"] {
            assert_eq!(fs::read(self.directory.join(name)).unwrap(), b"keep");
        }
    }
}

#[test]
fn artifact_cleanup_recovers_partial_host_deletion_and_lost_receipt_after_remount() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let c = retired(&mut store);
    let host = Host::new(&f.dir, &c);
    let browsing = retained(&store.db);
    let high = store.control.state().unwrap().high_water;
    assert!(
        store
            .issue_cleanup_artifact_removal(store.token(), operation())
            .is_err()
    );
    host.lookup(&mut store);
    let a = store
        .issue_cleanup_artifact_removal(store.token(), operation())
        .unwrap();
    let partial = host.clear(&a, 4);
    assert_eq!(
        store
            .finish_cleanup_artifacts(a, ArtifactResult::State(partial))
            .unwrap()
            .phase,
        Phase::ArtifactsPending
    );
    assert!(
        store
            .issue_cleanup_artifact_removal(store.token(), operation())
            .is_err()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .issue_cleanup_artifact_removal(store.token(), operation())
            .is_err()
    );
    host.lookup(&mut store);
    let a = store
        .issue_cleanup_artifact_removal(store.token(), operation())
        .unwrap();
    host.clear(&a, Artifact::ALL.len());
    drop(a); // The external deletion committed, but its reply was lost.
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(host.lookup(&mut store).phase, Phase::ArtifactsCleared);
    assert_eq!(retained(&store.db), browsing);
    assert_eq!(store.control.state().unwrap().high_water, high);
    assert!(store.require_sync_available().is_err());
    assert!(read_receipt(&store.db, operation()).unwrap().is_none());
    assert!(
        store
            .issue_cleanup_artifact_lookup(store.token(), operation())
            .is_err()
    );
    assert!(
        store
            .issue_cleanup_artifact_removal(store.token(), operation())
            .is_err()
    );
    host.assert_preserved();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(state(&store).phase, Phase::ArtifactsCleared);
    assert_eq!(
        store
            .retire_local_sync_metadata(store.token(), operation())
            .unwrap()
            .phase,
        Phase::ArtifactsCleared
    );
}

#[test]
fn artifact_cleanup_rejects_wrong_scope_unavailable_barriers_and_unissued_completion() {
    for variant in 0..8 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let c = retired(&mut store);
        let host = Host::new(&f.dir, &c);
        let a = store
            .issue_cleanup_artifact_lookup(store.token(), operation())
            .unwrap();
        let mut wrong = host.observation();
        match variant {
            0 => wrong.reference.push('x'),
            1 => wrong.retired_revision += 1,
            2 => wrong.enrollment_epoch += 1,
            3 => wrong.manifest_version += 1,
            4 => wrong.quiesced = false,
            5 => wrong.removed = vec![Artifact::Enrollment, Artifact::Enrollment],
            6 => {
                wrong.removed = Artifact::ALL.to_vec();
                wrong.receipt = true;
            }
            _ => {}
        }
        let result = if variant == 7 {
            ArtifactResult::Unavailable
        } else {
            ArtifactResult::State(wrong)
        };
        let r = store.finish_cleanup_artifacts(a, result);
        if variant != 7 {
            assert!(r.is_err(), "variant {variant}");
        }
        assert_eq!(state(&store).phase, Phase::ArtifactsPending);
        assert!(
            store
                .issue_cleanup_artifact_removal(store.token(), operation())
                .is_err()
        );
        assert!(store.require_sync_available().is_err());
        assert!(host.observation().removed.is_empty());
        host.assert_preserved();
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn artifact_cleanup_retires_retry_permission_before_fallible_work_and_late_callbacks() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let c = retired(&mut store);
    let host = Host::new(&f.dir, &c);
    let old = store
        .issue_cleanup_artifact_lookup(store.token(), operation())
        .unwrap();
    host.lookup(&mut store);
    assert!(matches!(
        store.finish_cleanup_artifacts(old, ArtifactResult::State(host.observation())),
        Err(Error::StaleSession)
    ));
    store.failure = Some(Failure::Row);
    assert!(
        store
            .issue_cleanup_artifact_removal(store.token(), operation())
            .is_err()
    );
    store.failure = None;
    assert!(
        store
            .issue_cleanup_artifact_removal(store.token(), operation())
            .is_err()
    );
    host.lookup(&mut store);
    let old = store
        .issue_cleanup_artifact_removal(store.token(), operation())
        .unwrap();
    let result = host.clear(&old, Artifact::ALL.len());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .finish_cleanup_artifacts(old, ArtifactResult::State(result))
            .is_err()
    );
    assert_eq!(host.lookup(&mut store).phase, Phase::ArtifactsCleared);
}

#[test]
fn artifact_cleanup_detects_regressed_partial_host_receipts() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let c = retired(&mut store);
    let host = Host::new(&f.dir, &c);
    host.lookup(&mut store);
    let a = store
        .issue_cleanup_artifact_removal(store.token(), operation())
        .unwrap();
    let partial = host.clear(&a, 3);
    store
        .finish_cleanup_artifacts(a, ArtifactResult::State(partial))
        .unwrap();
    let a = store
        .issue_cleanup_artifact_lookup(store.token(), operation())
        .unwrap();
    let mut regressed = host.observation();
    regressed.removed.pop();
    assert!(
        store
            .finish_cleanup_artifacts(a, ArtifactResult::State(regressed))
            .is_err()
    );
    assert!(
        store
            .issue_cleanup_artifact_removal(store.token(), operation())
            .is_err()
    );
    host.lookup(&mut store);
    assert!(
        store
            .issue_cleanup_artifact_removal(store.token(), operation())
            .is_ok()
    );
}

#[test]
fn artifact_cleanup_empty_inventory_requires_receipt_and_late_removal_preserves_new_data() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let c = retired(&mut store);
    let host = Host::new(&f.dir, &c);
    for k in Artifact::ALL {
        fs::remove_file(host.directory.join(format!("{k:?}"))).unwrap();
    }
    assert_eq!(host.lookup(&mut store).phase, Phase::ArtifactsPending);
    let late = store
        .issue_cleanup_artifact_removal(store.token(), operation())
        .unwrap();
    host.lookup(&mut store);
    let current = store
        .issue_cleanup_artifact_removal(store.token(), operation())
        .unwrap();
    let receipt = host.clear(&current, Artifact::ALL.len());
    assert_eq!(
        store
            .finish_cleanup_artifacts(current, ArtifactResult::State(receipt))
            .unwrap()
            .phase,
        Phase::ArtifactsCleared
    );
    for k in Artifact::ALL {
        fs::write(host.directory.join(format!("{k:?}")), b"new-epoch").unwrap();
    }
    let historical_receipt = host.clear(&late, Artifact::ALL.len());
    assert!(historical_receipt.receipt);
    assert!(
        store
            .finish_cleanup_artifacts(late, ArtifactResult::State(historical_receipt))
            .is_err()
    );
    for k in Artifact::ALL {
        assert_eq!(
            fs::read(host.directory.join(format!("{k:?}"))).unwrap(),
            b"new-epoch"
        );
    }
}

#[test]
fn artifact_cleanup_every_write_failure_preserves_external_receipts_and_requires_fresh_lookup() {
    for point in 0..5 {
        for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let c = retired(&mut store);
            let host = Host::new(&f.dir, &c);
            let attempt = match point {
                0 => None,
                1 => Some(
                    store
                        .issue_cleanup_artifact_lookup(store.token(), operation())
                        .unwrap(),
                ),
                _ => {
                    host.lookup(&mut store);
                    if point == 2 {
                        None
                    } else {
                        Some(
                            store
                                .issue_cleanup_artifact_removal(store.token(), operation())
                                .unwrap(),
                        )
                    }
                }
            };
            let result = attempt.as_ref().map(|a| {
                if point == 1 {
                    host.observation()
                } else {
                    host.clear(a, if point == 3 { 3 } else { Artifact::ALL.len() })
                }
            });
            let before = f.scan();
            store.failure = Some(failure);
            let failed = if let Some(a) = attempt {
                store
                    .finish_cleanup_artifacts(a, ArtifactResult::State(result.unwrap()))
                    .map(|_| ())
            } else if point == 0 {
                store
                    .issue_cleanup_artifact_lookup(store.token(), operation())
                    .map(|_| ())
            } else {
                store
                    .issue_cleanup_artifact_removal(store.token(), operation())
                    .map(|_| ())
            };
            assert!(failed.is_err(), "point={point}, failure={failure:?}");
            store.failure = None;
            if failure != Failure::Commit {
                assert_eq!(f.scan(), before);
            }
            assert!(
                store
                    .issue_cleanup_artifact_removal(store.token(), operation())
                    .is_err()
            );
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            assert!(
                store
                    .issue_cleanup_artifact_removal(store.token(), operation())
                    .is_err()
            );
            if state(&store).phase != Phase::ArtifactsCleared
                && host.lookup(&mut store).phase != Phase::ArtifactsCleared
            {
                let a = store
                    .issue_cleanup_artifact_removal(store.token(), operation())
                    .unwrap();
                let result = host.clear(&a, Artifact::ALL.len());
                store
                    .finish_cleanup_artifacts(a, ArtifactResult::State(result))
                    .unwrap();
            }
            assert_eq!(state(&store).phase, Phase::ArtifactsCleared);
            host.assert_preserved();
        }
    }
}

#[test]
fn artifact_cleanup_response_and_fresh_permission_are_fenced_by_account_and_control_state() {
    let a = Fixture::new();
    let b = Fixture::new_named("other");
    let mut la = locking::AccountLock::acquire(&a.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&b.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &a.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &b.identity).unwrap();
    let mut sa = Store::open(&mut ca, &a.path).unwrap();
    let mut sb = Store::open(&mut cb, &b.path).unwrap();
    let ac = retired(&mut sa);
    let bc = retired(&mut sb);
    let ah = Host::new(&a.dir, &ac);
    let bh = Host::new(&b.dir, &bc);
    assert_ne!(ac.host_reference, bc.host_reference);
    let aa = sa
        .issue_cleanup_artifact_lookup(sa.token(), operation())
        .unwrap();
    let before = b.scan();
    assert!(
        sb.finish_cleanup_artifacts(aa, ArtifactResult::State(ah.observation()))
            .is_err()
    );
    assert_eq!(b.scan(), before);
    bh.lookup(&mut sb);
    let control_db = Connection::open(b.dir.join("control.sqlite")).unwrap();
    control_db
        .execute_batch("ALTER TABLE control_meta RENAME TO unavailable_control")
        .unwrap();
    assert!(
        sb.issue_cleanup_artifact_removal(sb.token(), operation())
            .is_err()
    );
    control_db
        .execute_batch("ALTER TABLE unavailable_control RENAME TO control_meta")
        .unwrap();
    assert!(
        sb.issue_cleanup_artifact_removal(sb.token(), operation())
            .is_err()
    );
}

#[test]
fn artifact_cleanup_corrupt_receipts_refuse_decode_and_mount_without_erasure() {
    for variant in 0..8 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let c = retired(&mut store);
        let host = Host::new(&f.dir, &c);
        host.lookup(&mut store);
        let a = store
            .issue_cleanup_artifact_removal(store.token(), operation())
            .unwrap();
        let result = host.clear(&a, Artifact::ALL.len());
        store
            .finish_cleanup_artifacts(a, ArtifactResult::State(result))
            .unwrap();
        // Mutate the documented format and recompute its checksum independently:
        // malformed shape must fail even with a valid SHA-256, not only a bad hash.
        let (mut bytes, phase, epoch, security, attempt, device, mut revision):
            (Vec<u8>, i64, i64, i64, i64, Vec<u8>, Option<i64>) = store.db.query_row(
            "SELECT evidence,stage,enrollment_epoch,security_generation,attempt_count,public_key_identity,expected_revision FROM lifecycle_journals WHERE operation_uuid=?",
            [operation().as_bytes().as_slice()], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))).unwrap();
        let n = bytes.len();
        match variant {
            0 => bytes[n - 10..n - 8].copy_from_slice(&0_u16.to_be_bytes()),
            1 => bytes[n - 10..n - 8].copy_from_slice(&u16::MAX.to_be_bytes()),
            2 => bytes[n - 8..].copy_from_slice(&0_i64.to_be_bytes()),
            3 => bytes[n - 8..].copy_from_slice(&(-1_i64).to_be_bytes()),
            4 => bytes[n - 8..].copy_from_slice(&i64::MAX.to_be_bytes()),
            5 => bytes[b"phi-sync-cleanup-v1\0".len() + 17] = 5,
            6 => revision = None,
            _ => bytes[n - 12..n - 10].copy_from_slice(&2_u16.to_be_bytes()),
        }
        let mut h = Sha256::new();
        h.update(b"phi-sync-cleanup-journal-v3\0");
        h.update(operation().as_bytes());
        for v in [phase, epoch, security, attempt] {
            h.update(v.to_be_bytes());
        }
        h.update(&device);
        h.update(&bytes);
        h.update(revision.unwrap_or(-1).to_be_bytes());
        let digest: [u8; 32] = h.finalize().into();
        store.db.execute("UPDATE lifecycle_journals SET evidence=?,expected_revision=?,decision_digest=? WHERE operation_uuid=?",params![bytes,revision,digest.as_slice(),operation().as_bytes().as_slice()]).unwrap();
        assert!(
            store
                .inspect_sync_cleanup(store.token(), operation())
                .is_err()
        );
        drop(store);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err());
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn artifact_cleanup_crash_child() {
    let Ok(path) = std::env::var("PHI_ARTIFACT_DATA") else {
        return;
    };
    let path = PathBuf::from(path);
    let mut lock = locking::AccountLock::acquire(path.parent().unwrap()).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let host = Host::reopen(path.parent().unwrap(), &state(&store));
    host.lookup(&mut store);
    let a = store
        .issue_cleanup_artifact_removal(store.token(), operation())
        .unwrap();
    let point = std::env::var("PHI_ARTIFACT_POINT").unwrap();
    let result = host.clear(
        &a,
        if point == "partial" {
            5
        } else {
            Artifact::ALL.len()
        },
    );
    if point == "partial" {
        std::process::exit(77);
    }
    if point == "before_commit" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(78) }))
            .unwrap();
    }
    store
        .finish_cleanup_artifacts(a, ArtifactResult::State(result))
        .unwrap();
    std::process::exit(79);
}

#[test]
fn artifact_cleanup_process_exit_recovers_partial_deletion_and_receipt_commit_boundaries() {
    for point in ["partial", "before_commit", "before_ack"] {
        let f = Fixture::new();
        {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            Host::new(&f.dir, &retired(&mut store));
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "data::tests::cleanup_tests::artifact_tests::artifact_cleanup_crash_child",
                "--nocapture",
            ])
            .env("PHI_ARTIFACT_DATA", &f.path)
            .env("PHI_ARTIFACT_POINT", point)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(match point {
                "partial" => 77,
                "before_commit" => 78,
                _ => 79,
            }),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let host = Host::reopen(&f.dir, &state(&store));
        if point == "partial" {
            assert_eq!(host.lookup(&mut store).phase, Phase::ArtifactsPending);
            let a = store
                .issue_cleanup_artifact_removal(store.token(), operation())
                .unwrap();
            let result = host.clear(&a, Artifact::ALL.len());
            store
                .finish_cleanup_artifacts(a, ArtifactResult::State(result))
                .unwrap();
        } else if point == "before_commit" {
            assert_eq!(host.lookup(&mut store).phase, Phase::ArtifactsCleared);
        }
        assert_eq!(state(&store).phase, Phase::ArtifactsCleared);
        assert!(store.require_sync_available().is_err());
        assert!(read_receipt(&store.db, operation()).unwrap().is_none());
        host.assert_preserved();
    }
}
