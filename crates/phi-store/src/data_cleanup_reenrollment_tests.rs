//! Gap R-1: a fresh-account bootstrap on the same store after a completed
//! last-device reset (owner decision 2026-10-30: reset flows early).
use super::completion_tests::{finish_ready_cleanup_keyed, pair};
use super::*;
use crate::data::enrollment::CreateResult;
use phi_core::keys::{SymmetricKey, bootstrap::Draft};

fn op(n: u8) -> OperationId {
    let mut id = [0x7a; 16];
    id[15] = n;
    OperationId::from_bytes(id)
}
/// The fixed IDs of the fresh enrollment that follows a reset.
pub(in crate::data::tests) struct Fresh {
    pub bootstrap: OperationId,
    pub registration: OperationId,
    pub domain: OperationId,
    pub pairing: OperationId,
}
pub(in crate::data::tests) const FRESH: Fresh = Fresh {
    bootstrap: OperationId::from_bytes([0x7b; 16]),
    registration: OperationId::from_bytes([0x7c; 16]),
    domain: OperationId::from_bytes([0x7d; 16]),
    pairing: OperationId::from_bytes([0x7e; 16]),
};
/// Reset a paired store through cleanup mode 3; returns the rotated key and the
/// reset's rotation-child epoch.
pub(in crate::data::tests) fn reset(
    store: &mut Store<'_, '_>,
    operation: OperationId,
    registration: OperationId,
) -> (DevicePrivateKey, i64) {
    store
        .stage_sync_cleanup(store.token(), operation, registration, Mode::ResetAccount)
        .unwrap();
    let a = store.issue_cleanup_reset(store.token(), operation).unwrap();
    let answer = super::reset_tests::reset_answer(a.cleanup());
    store.finish_cleanup_reset(a, &answer).unwrap();
    let (_, key) = finish_ready_cleanup_keyed(store, operation);
    let child = store
        .inspect_sync_cleanup(store.token(), operation)
        .unwrap()
        .unwrap()
        .rotation
        .unwrap();
    let epoch: i64 = store
        .db
        .query_row(
            "SELECT enrollment_epoch FROM lifecycle_journals WHERE operation_uuid=?",
            [child.as_bytes().as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    (key.unwrap(), epoch)
}
/// Stage and create the new account with the rotated key (the host's account
/// GET answered 404 after the reset).
pub(in crate::data::tests) fn bootstrap_again(
    store: &mut Store<'_, '_>,
    draft: &Draft,
) -> enrollment::Bootstrap {
    let b = store
        .stage_bootstrap(store.token(), FRESH.bootstrap, draft)
        .unwrap();
    let create = store
        .issue_bootstrap_create(store.token(), FRESH.bootstrap)
        .unwrap();
    store
        .finish_bootstrap_create(create, CreateResult::Created)
        .unwrap();
    b
}
/// Confirm, register, authorize and pair the fresh account.
pub(in crate::data::tests) fn enroll_again(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    draft: &Draft,
    code: &str,
) -> Outcome {
    store
        .stage_bootstrap_registration(
            store.token(),
            FRESH.registration,
            FRESH.bootstrap,
            "Synthetic 设备",
            "mac",
        )
        .unwrap();
    store
        .confirm_bootstrap_recovery(store.token(), FRESH.bootstrap, code, private)
        .unwrap();
    let (proof, ark): (_, SymmetricKey) =
        registration_tests::authorize_at(store, draft, private, FRESH.registration);
    pair(store, private, &proof, &ark, FRESH.domain, FRESH.pairing)
}
fn live_epochs(db: &Connection) -> Vec<(i64, i64)> {
    db.prepare("SELECT kind,enrollment_epoch FROM lifecycle_journals WHERE kind IN (1,2,5,6) AND stage<>100 ORDER BY kind")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn reset_admits_one_fresh_bootstrap_with_the_rotated_key_at_the_next_epoch() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let old = pairing_completion_tests::prepared(&mut store);
    store
        .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &old)
        .unwrap();
    // A synthetic outdated acceptance version on the retired enrollment's
    // row (M5 W8): the retirement deletes the row, and the new enrollment's
    // row below starts at this build's version.
    store
        .db
        .execute_batch("UPDATE sync_state SET inbound_acceptance_version=0; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1;")
        .unwrap();
    let (rotated, child) = reset(&mut store, op(1), registration());
    assert!(
        store
            .db
            .query_row("SELECT count(*) FROM sync_state", [], |r| r
                .get::<_, i64>(0))
            .unwrap()
            == 0
    );
    assert_ne!(rotated.public_key().unwrap(), old.public_key().unwrap());
    // The old identity never reaches the new account.
    let (stale, _) = Draft::generate(old.public_key().unwrap()).unwrap();
    assert!(matches!(
        store.stage_bootstrap(store.token(), FRESH.bootstrap, &stale),
        Err(Error::RecoveryRequired)
    ));
    let (draft, code) = Draft::generate(rotated.public_key().unwrap()).unwrap();
    let b = bootstrap_again(&mut store, &draft);
    assert_eq!(b.enrollment_epoch, child + 1);
    // One fresh bootstrap only.
    let (other, _) = Draft::generate(rotated.public_key().unwrap()).unwrap();
    assert!(matches!(
        store.stage_bootstrap(store.token(), op(9), &other),
        Err(Error::RecoveryRequired)
    ));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let receipt = enroll_again(&mut store, &rotated, &draft, code.expose());
    assert!(store.require_sync_available().is_ok());
    // Every live credential, key effect and the sync state belong to the new epoch.
    let epoch = child + 1;
    assert!(live_epochs(&store.db).iter().all(|(_, e)| *e == epoch));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT enrollment_epoch,inbound_acceptance_version FROM sync_state",
                [],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            )
            .unwrap(),
        (epoch, i64::from(phi_core::sync::INBOUND_ACCEPTANCE_VERSION))
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .complete_pairing(store.token(), FRESH.pairing, &rotated)
            .unwrap(),
        receipt
    );
    // The new enrollment can itself be reset again and set up once more.
    let (again, child2) = reset(&mut store, op(2), FRESH.registration);
    assert!(child2 > epoch);
    assert_ne!(again.public_key().unwrap(), rotated.public_key().unwrap());
}

#[test]
fn without_a_completed_cleanup_only_the_epoch_one_bootstrap_is_admitted() {
    // A fresh store: epoch 1.
    {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let key = DevicePrivateKey::from_bytes(&[3; 32]).unwrap();
        let (draft, _) = Draft::generate(key.public_key().unwrap()).unwrap();
        store
            .first_setup_admission(store.token(), draft.device())
            .unwrap();
        assert_eq!(
            store
                .stage_bootstrap(store.token(), FRESH.bootstrap, &draft)
                .unwrap()
                .enrollment_epoch,
            1
        );
    }
    // A paired store, a rejected reset and a pending reset: no second
    // bootstrap (the enrollment is not closed by a completed cleanup).
    for case in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let old = pairing_completion_tests::prepared(&mut store);
        store
            .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &old)
            .unwrap();
        match case {
            0 => {}
            1 => {
                store
                    .stage_sync_cleanup(store.token(), op(1), registration(), Mode::ResetAccount)
                    .unwrap();
                let a = store.issue_cleanup_reset(store.token(), op(1)).unwrap();
                store
                    .finish_cleanup_reset(a, &phi_core::keys::reset::Response::NotLastDevice)
                    .unwrap();
            }
            _ => {
                store
                    .stage_sync_cleanup(store.token(), op(1), registration(), Mode::ResetAccount)
                    .unwrap();
                let a = store.issue_cleanup_reset(store.token(), op(1)).unwrap();
                let answer = super::reset_tests::reset_answer(a.cleanup());
                store.finish_cleanup_reset(a, &answer).unwrap();
            }
        }
        let (draft, _) = Draft::generate(old.public_key().unwrap()).unwrap();
        assert!(
            store
                .first_setup_admission(store.token(), draft.device())
                .is_err(),
            "case {case}"
        );
        assert!(
            store
                .stage_bootstrap(store.token(), FRESH.bootstrap, &draft)
                .is_err(),
            "case {case}"
        );
        assert!(
            store
                .inspect_bootstrap(store.token(), FRESH.bootstrap)
                .unwrap()
                .is_none()
        );
    }
}

/// Open point 63 (the coordinator's ruling of 2026-12-03): a completed
/// removal of this device and a completed reconfiguration admit one new
/// bootstrap at the epoch after the one that the cleanup closed, as a
/// completed reset does. After the removal it carries the rotated key, never
/// an earlier one; after the reconfiguration the key of the enrollment that
/// it closed. The new enrollment pairs, and its store mounts again.
#[test]
fn a_completed_removal_or_reconfiguration_admits_one_new_bootstrap() {
    for removal in [true, false] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let old = pairing_completion_tests::prepared(&mut store);
        store
            .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &old)
            .unwrap();
        let epoch_before: i64 = store
            .db
            .query_row(
                "SELECT max(enrollment_epoch) FROM lifecycle_journals",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let key = if removal {
            store
                .stage_sync_cleanup(store.token(), op(1), registration(), Mode::RemoveDevice)
                .unwrap();
            let a = store.issue_cleanup_revoke(store.token(), op(1)).unwrap();
            store
                .finish_test_cleanup_revoke(a, RevokeResult::Acknowledged)
                .unwrap();
            finish_ready_cleanup_keyed(&mut store, op(1)).1.unwrap()
        } else {
            super::completion_tests::cleanup_from(
                &mut store,
                op(1),
                registration(),
                Mode::Reconfigure,
            );
            DevicePrivateKey::from_bytes(&[101; 32]).unwrap()
        };
        let closed = store.completed_sync_cleanup_epoch(store.token()).unwrap();
        assert!(closed.is_some_and(|c| c >= epoch_before), "{removal}");
        if removal {
            // The old identity never reaches the new account.
            let (stale, _) = Draft::generate(old.public_key().unwrap()).unwrap();
            assert!(
                store
                    .first_setup_admission(store.token(), stale.device())
                    .is_err()
            );
            assert!(matches!(
                store.stage_bootstrap(store.token(), FRESH.bootstrap, &stale),
                Err(Error::RecoveryRequired)
            ));
        }
        // A key that the store never knew is refused either way.
        let foreign = DevicePrivateKey::from_bytes(&[0x5c; 32]).unwrap();
        let (foreign, _) = Draft::generate(foreign.public_key().unwrap()).unwrap();
        assert!(
            store
                .first_setup_admission(store.token(), foreign.device())
                .is_err()
        );
        let (draft, code) = Draft::generate(key.public_key().unwrap()).unwrap();
        store
            .first_setup_admission(store.token(), draft.device())
            .unwrap();
        let b = bootstrap_again(&mut store, &draft);
        assert_eq!(Some(b.enrollment_epoch), closed.map(|c| c + 1), "{removal}");
        // One new bootstrap only, and the admission says so too.
        assert!(
            store
                .first_setup_admission(store.token(), draft.device())
                .is_err()
        );
        let (other, _) = Draft::generate(key.public_key().unwrap()).unwrap();
        assert!(matches!(
            store.stage_bootstrap(store.token(), op(9), &other),
            Err(Error::RecoveryRequired)
        ));
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        enroll_again(&mut store, &key, &draft, code.expose());
        assert!(store.require_sync_available().is_ok());
        let epoch = closed.unwrap() + 1;
        assert!(live_epochs(&store.db).iter().all(|(_, e)| *e == epoch));
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn reenrollment_crash_child() {
    let Ok(path) = std::env::var("PHI_REENROLL_DATA") else {
        return;
    };
    let path = PathBuf::from(path);
    let mut lock = locking::AccountLock::acquire(path.parent().unwrap()).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let draft = Draft::decode(&hex(&std::env::var("PHI_REENROLL_DRAFT").unwrap())).unwrap();
    if std::env::var("PHI_REENROLL_WHEN").unwrap() == "before_commit" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(81) }))
            .unwrap();
    }
    store
        .stage_bootstrap(store.token(), FRESH.bootstrap, &draft)
        .unwrap();
    std::process::exit(82);
}
fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn reenrollment_process_exit_around_the_new_bootstrap_recovers_one_journal() {
    for when in ["before_commit", "before_ack"] {
        let f = Fixture::new();
        let (rotated, child) = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let old = pairing_completion_tests::prepared(&mut store);
            store
                .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &old)
                .unwrap();
            reset(&mut store, op(1), registration())
        };
        let (draft, code) = Draft::generate(rotated.public_key().unwrap()).unwrap();
        let encoded: String = draft.encode().iter().map(|b| format!("{b:02x}")).collect();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "data::tests::cleanup_tests::reenrollment_tests::reenrollment_crash_child",
                "--nocapture",
            ])
            .env("PHI_REENROLL_DATA", &f.path)
            .env("PHI_REENROLL_DRAFT", encoded)
            .env("PHI_REENROLL_WHEN", when)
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
        let seen = store
            .inspect_bootstrap(store.token(), FRESH.bootstrap)
            .unwrap();
        assert_eq!(seen.is_some(), when == "before_ack");
        // Exact replay returns or creates the one journal; another draft conflicts.
        let b = bootstrap_again(&mut store, &draft);
        assert_eq!(b.enrollment_epoch, child + 1);
        let (other, _) = Draft::generate(rotated.public_key().unwrap()).unwrap();
        assert!(matches!(
            store.stage_bootstrap(store.token(), FRESH.bootstrap, &other),
            Err(Error::OperationIdConflict)
        ));
        enroll_again(&mut store, &rotated, &draft, code.expose());
        assert!(store.require_sync_available().is_ok());
    }
}

#[test]
fn reenrollment_forged_epochs_refuse_mount_without_erasing_history() {
    // (forged epoch offset from the valid successor epoch, with a reset first)
    for (index, (offset, with_reset)) in [(0, true), (1, true), (-1, true), (1, false)]
        .into_iter()
        .enumerate()
    {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (operation, valid) = if with_reset {
            let old = pairing_completion_tests::prepared(&mut store);
            store
                .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &old)
                .unwrap();
            let (rotated, child) = reset(&mut store, op(1), registration());
            let (draft, _) = Draft::generate(rotated.public_key().unwrap()).unwrap();
            bootstrap_again(&mut store, &draft);
            (FRESH.bootstrap, child + 1)
        } else {
            // A first bootstrap claiming a later epoch with no reset proof.
            let (_, draft, _) = registration_tests::prepare(&mut store);
            let _ = draft;
            (registration_tests::bootstrap(), 1)
        };
        drop(store);
        let db = f.connection();
        enrollment::forge_epoch(&db, operation, valid + offset);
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

/// A device-only Profile (`docs/sync-design.md`, "Device-only Profiles")
/// stays out of the account through a reset and through a removal of this
/// device, and through the new pairing after either: only `Default` is mapped,
/// and its rows, its Space and its mark are untouched.
#[test]
fn a_device_only_profile_stays_out_through_a_reset_or_a_removal_and_a_new_pairing() {
    use crate::data::profile_reconcile::Reconciliation;
    for removal in [true, false] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let agent = LocalProfileId::new("Profile 7".into()).unwrap();
        let mut list = native_list(&store.db);
        list.push(pairing_review::NativeProfile {
            id: agent.clone(),
            name: "Phi Agent (reserved)".into(),
            device_only: true,
        });
        assert!(matches!(
            store
                .reconcile_native_profiles(store.token(), &list)
                .unwrap(),
            Reconciliation::Changed { .. }
        ));
        let request = Request {
            store: store.token.store,
            operation: op(40),
            expected_revision: None,
            command: Command::CreateSpace(phi_core::commands::CreateSpace {
                profile: agent.clone(),
                name: "Agent work".into(),
                color_hex: "#123456".into(),
                icon_name: "phi:work".into(),
                root_title: "Bookmarks".into(),
                after: None,
            }),
        };
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::SpaceCreated { .. }
        ));
        let agent_rows = |db: &Connection| -> Vec<(String, i64, i64)> {
            db.prepare("SELECT s.local_id,p.scope,p.availability FROM profiles p LEFT JOIN spaces s ON s.profile_id=p.local_id WHERE p.local_id='Profile 7'")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let mapped = |db: &Connection| -> Vec<String> {
            db.prepare("SELECT local_id FROM profile_mappings ORDER BY local_id")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let before = agent_rows(&store.db);
        let old = pairing_completion_tests::prepared(&mut store);
        store
            .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &old)
            .unwrap();
        assert_eq!(mapped(&store.db), ["Default"], "{removal}");
        let key = if removal {
            store
                .stage_sync_cleanup(store.token(), op(1), registration(), Mode::RemoveDevice)
                .unwrap();
            let a = store.issue_cleanup_revoke(store.token(), op(1)).unwrap();
            store
                .finish_test_cleanup_revoke(a, RevokeResult::Acknowledged)
                .unwrap();
            finish_ready_cleanup_keyed(&mut store, op(1)).1.unwrap()
        } else {
            reset(&mut store, op(1), registration()).0
        };
        assert!(mapped(&store.db).is_empty(), "{removal}");
        assert_eq!(agent_rows(&store.db), before, "{removal}");
        let (draft, code) = Draft::generate(key.public_key().unwrap()).unwrap();
        bootstrap_again(&mut store, &draft);
        enroll_again(&mut store, &key, &draft, code.expose());
        assert_eq!(mapped(&store.db), ["Default"], "{removal}");
        assert_eq!(agent_rows(&store.db), before, "{removal}");
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM space_mappings WHERE local_ref_id IN (SELECT local_id FROM spaces WHERE profile_id='Profile 7')",
                    [],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap(),
            0
        );
    }
}
