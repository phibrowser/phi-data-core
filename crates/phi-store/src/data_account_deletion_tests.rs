//! Account deletion seal and device-key removal (PHI-1798).
use super::*;
use crate::data::account_deletion::{AccountDeletion, Phase, RemovalResult};
use crate::data::cleanup::Mode;
use cleanup_tests::completion_tests::cleanup_from;
use phi_core::keys::DevicePrivateKey;

fn deletion() -> OperationId {
    OperationId::from_bytes([77; 16])
}
fn cleanup_op() -> OperationId {
    OperationId::from_bytes([233; 16])
}
fn registration() -> OperationId {
    OperationId::from_bytes([191; 16])
}
/// A paired store whose self-removal completed, so the manifest holds the
/// original and the rotated identity plus one rotation reference; then paired
/// again is not possible without a new account, which the test does not need.
fn removed_once(store: &mut Store<'_, '_>) {
    let private = pairing_completion_tests::prepared(store);
    store
        .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
        .unwrap();
    let mut r = request(234, "Row kept until the host wipes the data root");
    r.expected_revision = None;
    store.execute(store.token(), &r).unwrap();
    cleanup_from(store, cleanup_op(), registration(), Mode::RemoveDevice);
}
fn complete(d: &AccountDeletion) -> RemovalResult {
    RemovalResult::State {
        reference: d.keys.reference.clone(),
        account_item_absent: true,
        absent_references: d.keys.rotation_references.clone(),
    }
}
fn assert_withdrawn(store: &mut Store<'_, '_>) {
    assert!(matches!(
        store.require_sync_available(),
        Err(Error::AccountDeleted)
    ));
    assert!(matches!(
        store.stage_sync_cleanup(
            store.token(),
            OperationId::from_bytes([236; 16]),
            registration(),
            Mode::Reconfigure
        ),
        Err(Error::AccountDeleted)
    ));
    let key = DevicePrivateKey::from_bytes(&[9; 32])
        .unwrap()
        .public_key()
        .unwrap();
    assert!(
        store
            .stage_device_rotation(store.token(), OperationId::from_bytes([237; 16]), &key)
            .is_err()
    );
}

#[test]
fn account_deletion_seals_the_store_and_removes_every_listed_device_key() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    removed_once(&mut store);
    assert!(store.require_sync_available().is_ok());
    let sealed = store
        .seal_account_deletion(store.token(), deletion())
        .unwrap();
    assert_eq!(sealed.phase, Phase::Sealed);
    assert_eq!(sealed.keys.identities.len(), 2);
    assert_eq!(sealed.keys.rotation_references.len(), 1);
    assert!(
        sealed.keys.rotation_references[0].starts_with("phi.device.rotation.v1/")
            && sealed
                .keys
                .reference
                .starts_with("phi.account.deletion.v1/")
    );
    assert_withdrawn(&mut store);
    // Local rows are the host's to wipe with the data root.
    assert_eq!(
        title(&store.db),
        "Row kept until the host wipes the data root"
    );
    // Exact retry returns the journal; one deletion per store.
    assert_eq!(
        store
            .seal_account_deletion(store.token(), deletion())
            .unwrap(),
        sealed
    );
    assert!(matches!(
        store.seal_account_deletion(store.token(), OperationId::from_bytes([78; 16])),
        Err(Error::OperationIdConflict)
    ));
    // Unavailable keychain, then a partial removal: nothing is proven.
    let a = store
        .issue_account_key_removal(store.token(), deletion())
        .unwrap();
    assert_eq!(a.deletion().keys, sealed.keys);
    let c = store
        .finish_account_key_removal(a, RemovalResult::Unavailable)
        .unwrap();
    assert_eq!(c.phase, Phase::RemovalUncertain);
    let a = store
        .issue_account_key_removal(store.token(), deletion())
        .unwrap();
    let partial = RemovalResult::State {
        reference: sealed.keys.reference.clone(),
        account_item_absent: true,
        absent_references: vec![],
    };
    assert_eq!(
        store.finish_account_key_removal(a, partial).unwrap().phase,
        Phase::RemovalUncertain
    );
    // A receipt for another reference is refused and changes nothing.
    let a = store
        .issue_account_key_removal(store.token(), deletion())
        .unwrap();
    let foreign = RemovalResult::State {
        reference: "phi.account.deletion.v1/other".into(),
        account_item_absent: true,
        absent_references: sealed.keys.rotation_references.clone(),
    };
    assert!(matches!(
        store.finish_account_key_removal(a, foreign),
        Err(Error::InvalidData)
    ));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_withdrawn(&mut store);
    let a = store
        .issue_account_key_removal(store.token(), deletion())
        .unwrap();
    let done = store
        .finish_account_key_removal(a, complete(&sealed))
        .unwrap();
    assert_eq!(done.phase, Phase::KeysRemoved);
    assert!(
        store
            .issue_account_key_removal(store.token(), deletion())
            .is_err()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let scan = f.scan();
    assert_eq!(
        store.inspect_account_deletion(store.token()).unwrap(),
        Some(done.clone())
    );
    assert_eq!(
        store
            .seal_account_deletion(store.token(), deletion())
            .unwrap(),
        done
    );
    assert_withdrawn(&mut store);
    assert_eq!(f.scan(), scan);
}

#[test]
fn account_deletion_supersedes_a_pending_cleanup_and_stops_its_rotation_child() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let private = pairing_completion_tests::prepared(&mut store);
    store
        .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
        .unwrap();
    store
        .stage_sync_cleanup(
            store.token(),
            cleanup_op(),
            registration(),
            Mode::ResetAccount,
        )
        .unwrap();
    let a = store
        .issue_cleanup_reset(store.token(), cleanup_op())
        .unwrap();
    let answer = cleanup_tests::reset_tests::reset_answer(a.cleanup());
    store.finish_cleanup_reset(a, &answer).unwrap();
    cleanup_tests::quiesce(&mut store, cleanup_op());
    store
        .retire_local_sync_metadata(store.token(), cleanup_op())
        .unwrap();
    cleanup_tests::completion_tests::artifacts(&mut store, cleanup_op());
    let child = store
        .stage_cleanup_rotation(store.token(), cleanup_op())
        .unwrap();
    // The device is being deleted with its account while its rotation child
    // is pending: the seal lists the child's reference and stops the child.
    let sealed = store
        .seal_account_deletion(store.token(), deletion())
        .unwrap();
    assert!(sealed.keys.rotation_references.contains(&child.reference));
    assert!(matches!(
        store.issue_rotation_lookup(store.token(), child.operation),
        Err(Error::AccountDeleted)
    ));
    assert!(
        store
            .complete_sync_cleanup(store.token(), cleanup_op())
            .is_err()
    );
    let a = store
        .issue_account_key_removal(store.token(), deletion())
        .unwrap();
    assert_eq!(
        store
            .finish_account_key_removal(a, complete(&sealed))
            .unwrap()
            .phase,
        Phase::KeysRemoved
    );
}

#[test]
fn account_deletion_before_a_cleanup_links_its_rotation_child_keeps_the_manifest_fixed() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let private = pairing_completion_tests::prepared(&mut store);
    store
        .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
        .unwrap();
    store
        .stage_sync_cleanup(
            store.token(),
            cleanup_op(),
            registration(),
            Mode::ResetAccount,
        )
        .unwrap();
    let a = store
        .issue_cleanup_reset(store.token(), cleanup_op())
        .unwrap();
    let answer = cleanup_tests::reset_tests::reset_answer(a.cleanup());
    store.finish_cleanup_reset(a, &answer).unwrap();
    cleanup_tests::quiesce(&mut store, cleanup_op());
    store
        .retire_local_sync_metadata(store.token(), cleanup_op())
        .unwrap();
    cleanup_tests::completion_tests::artifacts(&mut store, cleanup_op());
    let sealed = store
        .seal_account_deletion(store.token(), deletion())
        .unwrap();
    assert!(sealed.keys.rotation_references.is_empty());
    // Linking the child would issue a new key reference after the manifest.
    assert!(matches!(
        store.stage_cleanup_rotation(store.token(), cleanup_op()),
        Err(Error::AccountDeleted)
    ));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=9",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.inspect_account_deletion(store.token()).unwrap(),
        Some(sealed.clone())
    );
    let a = store
        .issue_account_key_removal(store.token(), deletion())
        .unwrap();
    assert_eq!(
        store
            .finish_account_key_removal(a, complete(&sealed))
            .unwrap()
            .phase,
        Phase::KeysRemoved
    );
}

#[test]
fn account_deletion_write_faults_roll_back_or_recover_one_result() {
    for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        removed_once(&mut store);
        store.failure = Some(failure);
        assert!(
            store
                .seal_account_deletion(store.token(), deletion())
                .is_err()
        );
        store.failure = None;
        if failure == Failure::Commit {
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
            assert_withdrawn(&mut store);
        } else {
            assert!(store.require_sync_available().is_ok());
            assert_eq!(store.inspect_account_deletion(store.token()).unwrap(), None);
        }
        let sealed = store
            .seal_account_deletion(store.token(), deletion())
            .unwrap();
        let a = store
            .issue_account_key_removal(store.token(), deletion())
            .unwrap();
        store.failure = Some(failure);
        assert!(
            store
                .finish_account_key_removal(a, complete(&sealed))
                .is_err()
        );
        store.failure = None;
        if failure == Failure::Commit {
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(
                store
                    .inspect_account_deletion(store.token())
                    .unwrap()
                    .unwrap()
                    .phase,
                Phase::KeysRemoved
            );
        } else {
            // The receipt was not recorded: dispatch again and record it.
            let a = store
                .issue_account_key_removal(store.token(), deletion())
                .unwrap();
            assert_eq!(
                store
                    .finish_account_key_removal(a, complete(&sealed))
                    .unwrap()
                    .phase,
                Phase::KeysRemoved
            );
        }
        assert_withdrawn(&mut store);
    }
}

#[test]
fn account_deletion_crash_child() {
    let Ok(path) = std::env::var("PHI_DELETION_DATA") else {
        return;
    };
    let path = PathBuf::from(path);
    let mut lock = locking::AccountLock::acquire(path.parent().unwrap()).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let step = std::env::var("PHI_DELETION_STEP").unwrap();
    let removal = (step == "removal").then(|| {
        store
            .issue_account_key_removal(store.token(), deletion())
            .unwrap()
    });
    if std::env::var("PHI_DELETION_WHEN").unwrap() == "before_commit" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(81) }))
            .unwrap();
    }
    if let Some(a) = removal {
        let result = complete(a.deletion());
        store.finish_account_key_removal(a, result).unwrap();
    } else {
        store
            .seal_account_deletion(store.token(), deletion())
            .unwrap();
    }
    std::process::exit(82);
}

#[test]
fn account_deletion_process_exit_preserves_seal_and_receipt_atomicity() {
    for step in ["seal", "removal"] {
        for when in ["before_commit", "before_ack"] {
            let f = Fixture::new();
            {
                let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
                let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
                let mut store = Store::open(&mut control, &f.path).unwrap();
                removed_once(&mut store);
                if step == "removal" {
                    store
                        .seal_account_deletion(store.token(), deletion())
                        .unwrap();
                }
            }
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "data::tests::account_deletion_tests::account_deletion_crash_child",
                    "--nocapture",
                ])
                .env("PHI_DELETION_DATA", &f.path)
                .env("PHI_DELETION_STEP", step)
                .env("PHI_DELETION_WHEN", when)
                .output()
                .unwrap();
            assert_eq!(
                output.status.code(),
                Some(if when == "before_commit" { 81 } else { 82 }),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let state = store.inspect_account_deletion(store.token()).unwrap();
            match (step, when) {
                ("seal", "before_commit") => {
                    assert_eq!(state, None);
                    assert!(store.require_sync_available().is_ok());
                }
                ("seal", _) => assert_eq!(state.unwrap().phase, Phase::Sealed),
                (_, "before_commit") => {
                    assert_eq!(state.unwrap().phase, Phase::RemovalUncertain)
                }
                _ => assert_eq!(state.unwrap().phase, Phase::KeysRemoved),
            }
            let sealed = store
                .seal_account_deletion(store.token(), deletion())
                .unwrap();
            if sealed.phase != Phase::KeysRemoved {
                let a = store
                    .issue_account_key_removal(store.token(), deletion())
                    .unwrap();
                store
                    .finish_account_key_removal(a, complete(&sealed))
                    .unwrap();
            }
            assert_withdrawn(&mut store);
        }
    }
}

#[test]
fn account_deletion_contradictory_journals_refuse_mount_without_erasing_history() {
    type Case = (Phase, u8, i64, fn(&mut Vec<u8>));
    fn keep(_: &mut Vec<u8>) {}
    let cases: [Case; 6] = [
        // Control: an unchanged RemovalUncertain journal mounts.
        (Phase::RemovalUncertain, 0, 1, keep),
        // Terminal without any dispatched removal.
        (Phase::KeysRemoved, 0, 0, keep),
        // A pending dispatch on a merely sealed journal.
        (Phase::Sealed, 1, 0, keep),
        // More removals than attempts.
        (Phase::RemovalUncertain, 0, 2, keep),
        // A manifest that omits the rotation reference this store issued.
        (Phase::RemovalUncertain, 0, 1, |e| {
            const L: usize = "phi.device.rotation.v1/".len() + 64;
            let n = e.len();
            assert!(e[n - L..].starts_with(b"phi.device.rotation.v1/"));
            assert_eq!(e[n - L - 2..n - L], (L as u16).to_be_bytes());
            e.truncate(n - L - 2);
            let count = e.len() - 2;
            assert_eq!(e[count..], 1_u16.to_be_bytes());
            e[count..].copy_from_slice(&0_u16.to_be_bytes());
        }),
        // An identity this store never enrolled.
        (Phase::RemovalUncertain, 0, 1, |e| {
            let at = MAGIC_LEN + 1 + 8 + 2;
            e[at..at + 32].fill(0x42);
        }),
    ];
    const MAGIC_LEN: usize = b"phi-account-deletion-v1\0".len();
    for (index, (phase, effect, removals, patch)) in cases.into_iter().enumerate() {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        removed_once(&mut store);
        store
            .seal_account_deletion(store.token(), deletion())
            .unwrap();
        let a = store
            .issue_account_key_removal(store.token(), deletion())
            .unwrap();
        store
            .finish_account_key_removal(a, RemovalResult::Unavailable)
            .unwrap();
        drop(store);
        let db = f.connection();
        account_deletion::forge(&db, phase, effect, removals, patch);
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
        drop(db);
        let before = f.scan();
        let opened = Store::open(&mut control, &f.path);
        assert_eq!(opened.is_ok(), index == 0, "case {index}");
        drop(opened);
        if index != 0 {
            assert_eq!(f.scan(), before, "case {index}");
        }
    }
}
