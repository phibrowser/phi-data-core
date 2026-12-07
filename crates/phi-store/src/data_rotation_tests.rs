use super::*;
use crate::data::rotation::{HostResult, HostState, Phase, Rotation, RotationAttempt};
use phi_core::keys::{DevicePrivateKey, DevicePublicKey};

fn op() -> OperationId {
    OperationId::from_bytes([231; 16])
}
fn old() -> DevicePrivateKey {
    DevicePrivateKey::from_bytes(&[19; 32]).unwrap()
}

struct Host {
    current: Option<Vec<u8>>,
    old_item: Option<Vec<u8>>,
    candidate: Option<Vec<u8>>,
    reference: Option<String>,
    expected: Option<DevicePublicKey>,
    retired: bool,
    stages: usize,
    activations: usize,
}
impl Host {
    fn new() -> Self {
        Self {
            current: Some(old().expose().to_vec()),
            old_item: Some(old().expose().to_vec()),
            candidate: None,
            reference: None,
            expected: None,
            retired: false,
            stages: 0,
            activations: 0,
        }
    }
    fn current_public(&self) -> Option<DevicePublicKey> {
        self.current.as_ref().map(|k| {
            DevicePrivateKey::from_bytes(k)
                .unwrap()
                .public_key()
                .unwrap()
        })
    }
    fn snapshot(&self) -> HostState {
        HostState {
            reference: self.reference.clone().unwrap(),
            expected_old: self.expected.clone().unwrap(),
            candidate: DevicePrivateKey::from_bytes(self.candidate.as_ref().unwrap())
                .unwrap()
                .public_key()
                .unwrap(),
            current: self.current_public(),
            old_retired: self.retired,
        }
    }
    fn lookup(&self, store: &mut Store<'_, '_>) -> Rotation {
        let a = store.issue_rotation_lookup(store.token(), op()).unwrap();
        let result = if self.candidate.is_some() {
            HostResult::State(self.snapshot())
        } else {
            HostResult::Absent {
                current: self.current_public(),
            }
        };
        store.finish_device_rotation(a, result).unwrap()
    }
    fn stage(&mut self, a: &RotationAttempt) -> HostState {
        let request = a.operation();
        assert!(
            self.current_public()
                .is_none_or(|p| p == request.expected_old)
        );
        if self.candidate.is_none() {
            self.candidate = Some(a.private_key().unwrap().expose().to_vec());
            self.reference = Some(request.reference.clone());
            self.expected = Some(request.expected_old.clone());
            self.stages += 1;
        } else {
            assert_eq!(self.reference.as_ref(), Some(&request.reference));
        }
        self.snapshot()
    }
    fn activate(&mut self, a: &RotationAttempt) -> HostState {
        assert_eq!(self.reference.as_ref(), Some(&a.operation().reference));
        assert_eq!(self.expected.as_ref(), Some(&a.operation().expected_old));
        let candidate = self.snapshot().candidate;
        assert_eq!(a.operation().candidate.as_ref(), Some(&candidate));
        assert!(
            self.current_public()
                .is_none_or(|p| p == a.operation().expected_old || p == candidate)
        );
        if self.current != self.candidate {
            self.current = self.candidate.clone();
            self.activations += 1;
        }
        self.snapshot()
    }
    fn retire(&mut self, a: &RotationAttempt) -> HostState {
        assert_eq!(self.current_public(), a.operation().candidate);
        assert_eq!(self.reference.as_ref(), Some(&a.operation().reference));
        if let Some(bytes) = &self.old_item {
            assert_eq!(
                DevicePrivateKey::from_bytes(bytes)
                    .unwrap()
                    .public_key()
                    .unwrap(),
                a.operation().expected_old
            );
        }
        self.old_item = None;
        self.retired = true;
        self.snapshot()
    }
}

#[test]
fn rotation_reconciles_lost_stage_activation_and_retirement_without_new_key() {
    let f = Fixture::new();
    let mut host = Host::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let first = store
        .stage_device_rotation(store.token(), op(), &old().public_key().unwrap())
        .unwrap();
    assert_eq!(first.phase, Phase::Prepared);
    assert!(store.issue_rotation_stage(store.token(), op()).is_err());
    host.lookup(&mut store);
    let a = store.issue_rotation_stage(store.token(), op()).unwrap();
    host.stage(&a);
    drop(a);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(store.issue_rotation_stage(store.token(), op()).is_err());
    assert_eq!(host.lookup(&mut store).phase, Phase::Staged);
    assert!(
        store
            .issue_rotation_retirement(store.token(), op())
            .is_err()
    );
    host.lookup(&mut store);
    let a = store
        .issue_rotation_activation(store.token(), op())
        .unwrap();
    host.activate(&a);
    drop(a);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(host.lookup(&mut store).phase, Phase::Activated);
    let a = store
        .issue_rotation_retirement(store.token(), op())
        .unwrap();
    host.retire(&a);
    drop(a);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let completed = host.lookup(&mut store);
    assert_eq!(completed.phase, Phase::Complete);
    assert_eq!(host.stages, 1);
    assert_eq!(host.activations, 1);
    assert_eq!(
        store
            .stage_device_rotation(store.token(), op(), &old().public_key().unwrap())
            .unwrap(),
        completed
    );
    assert!(store.issue_rotation_lookup(store.token(), op()).is_err());
    let key = host.candidate.as_ref().unwrap();
    for path in [&f.path, &f.path.with_file_name("data.sqlite-wal")] {
        if let Ok(bytes) = fs::read(path) {
            assert!(!bytes.windows(key.len()).any(|w| w == key));
        }
    }
    assert_eq!(store.control.state().unwrap().high_water, 50);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn unavailable_or_foreign_lookup_never_authorizes_key_generation() {
    for result in [
        HostResult::Unavailable,
        HostResult::Absent {
            current: Some(
                DevicePrivateKey::from_bytes(&[17; 32])
                    .unwrap()
                    .public_key()
                    .unwrap(),
            ),
        },
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        store
            .stage_device_rotation(store.token(), op(), &old().public_key().unwrap())
            .unwrap();
        let a = store.issue_rotation_lookup(store.token(), op()).unwrap();
        let _ = store.finish_device_rotation(a, result);
        assert!(store.issue_rotation_stage(store.token(), op()).is_err());
        assert!(
            store
                .issue_rotation_activation(store.token(), op())
                .is_err()
        );
    }
}

fn complete(store: &mut Store<'_, '_>, host: &mut Host) -> Rotation {
    host.lookup(store);
    let a = store.issue_rotation_stage(store.token(), op()).unwrap();
    let state = host.stage(&a);
    store
        .finish_device_rotation(a, HostResult::State(state))
        .unwrap();
    let a = store
        .issue_rotation_activation(store.token(), op())
        .unwrap();
    let state = host.activate(&a);
    store
        .finish_device_rotation(a, HostResult::State(state))
        .unwrap();
    let a = store
        .issue_rotation_retirement(store.token(), op())
        .unwrap();
    let state = host.retire(&a);
    store
        .finish_device_rotation(a, HostResult::State(state))
        .unwrap()
}

#[test]
fn late_staging_race_retains_first_candidate_and_rejects_stale_callbacks() {
    let f = Fixture::new();
    let mut host = Host::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store
        .stage_device_rotation(store.token(), op(), &old().public_key().unwrap())
        .unwrap();
    host.lookup(&mut store);
    let first = store.issue_rotation_stage(store.token(), op()).unwrap();
    // A prior stage is still queued when a fresh lookup observes no candidate.
    host.lookup(&mut store);
    let second = store.issue_rotation_stage(store.token(), op()).unwrap();
    assert_ne!(
        first.private_key().unwrap().public_key().unwrap(),
        second.private_key().unwrap().public_key().unwrap()
    );
    let first_state = host.stage(&first);
    let second_state = host.stage(&second);
    assert_eq!(first_state.candidate, second_state.candidate);
    assert_eq!(host.stages, 1);
    assert!(
        store
            .finish_device_rotation(first, HostResult::State(first_state.clone()))
            .is_err()
    );
    let staged = store
        .finish_device_rotation(second, HostResult::State(second_state))
        .unwrap();
    assert_eq!(staged.candidate, Some(first_state.candidate));
    assert!(store.issue_rotation_stage(store.token(), op()).is_err());
    host.lookup(&mut store);
    let a = store
        .issue_rotation_activation(store.token(), op())
        .unwrap();
    let state = host.activate(&a);
    store
        .finish_device_rotation(a, HostResult::State(state))
        .unwrap();
    let a = store
        .issue_rotation_retirement(store.token(), op())
        .unwrap();
    let state = host.retire(&a);
    store
        .finish_device_rotation(a, HostResult::State(state))
        .unwrap();
}

#[test]
fn new_recovery_after_rotation_preserves_old_history_but_never_revives_old_registration() {
    use crate::data::registration::{StatusResult, recovery::AccountResult};
    use phi_core::keys::{
        bootstrap::{AccountEnvelope, Draft, KDF_VERSION},
        devices::Device,
    };
    let f = Fixture::new();
    let mut host = Host::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let old_reg = OperationId::from_bytes([232; 16]);
    let (draft, code) = Draft::generate(old().public_key().unwrap()).unwrap();
    let account = AccountEnvelope {
        kdf_version: KDF_VERSION.into(),
        salt: draft.salt().to_vec(),
        recovery_envelope: draft.recovery_envelope().to_vec(),
    };
    let a = store
        .issue_recovery_account(
            store.token(),
            old_reg,
            &old().public_key().unwrap(),
            "old",
            "mac",
        )
        .unwrap();
    store
        .finish_recovery_account(a, AccountResult::Account(&account))
        .unwrap();
    store
        .confirm_recovery_registration(store.token(), old_reg, code.expose(), &old())
        .unwrap();
    assert!(
        store
            .stage_device_rotation(store.token(), op(), &old().public_key().unwrap())
            .is_err()
    );
    let a = store.issue_device_status(store.token(), old_reg).unwrap();
    store
        .finish_device_status(
            a,
            StatusResult::Devices(&[Device {
                id: old().public_key().unwrap().id(),
                public_key: old().public_key().unwrap().as_bytes().to_vec(),
                status: "revoked".into(),
            }]),
        )
        .unwrap();
    let history: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=8",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let rotation = store
        .stage_device_rotation(store.token(), op(), &old().public_key().unwrap())
        .unwrap();
    assert_eq!(rotation.enrollment_epoch, 2);
    let new_reg = OperationId::from_bytes([233; 16]);
    assert!(
        store
            .issue_recovery_account(
                store.token(),
                new_reg,
                &old().public_key().unwrap(),
                "new",
                "mac"
            )
            .is_err()
    );
    assert!(
        store
            .stage_legacy_approval(
                store.token(),
                new_reg,
                &old().public_key().unwrap(),
                "new",
                "mac"
            )
            .is_err()
    );
    complete(&mut store, &mut host);
    let new = DevicePrivateKey::from_bytes(host.current.as_ref().unwrap()).unwrap();
    assert!(store.issue_device_status(store.token(), old_reg).is_err());
    assert!(
        store
            .issue_recovery_account(
                store.token(),
                new_reg,
                &old().public_key().unwrap(),
                "new",
                "mac"
            )
            .is_err()
    );
    let a = store
        .issue_recovery_account(
            store.token(),
            new_reg,
            &new.public_key().unwrap(),
            "new",
            "mac",
        )
        .unwrap();
    store
        .finish_recovery_account(a, AccountResult::Account(&account))
        .unwrap();
    assert_eq!(
        store
            .confirm_recovery_registration(store.token(), new_reg, code.expose(), &new)
            .unwrap()
            .enrollment_epoch,
        3
    );
    assert_eq!(
        history,
        store
            .db
            .query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=8 AND operation_uuid=?",
                [old_reg.as_bytes().as_slice()],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(store.issue_device_status(store.token(), old_reg).is_err());
    let a = store.issue_device_status(store.token(), new_reg).unwrap();
    store
        .finish_device_status(a, StatusResult::Devices(&[]))
        .unwrap();
    let a = store
        .issue_device_registration(store.token(), new_reg)
        .unwrap();
    assert_eq!(
        phi_core::keys::open_device_key(a.envelope(), &new)
            .unwrap()
            .expose(),
        draft.recover(code.expose(), &old()).unwrap().expose()
    );
}

#[test]
fn native_reference_records_why_unknown_rotation_must_not_generate_and_replace_again() {
    let data: serde_json::Value =
        serde_json::from_str(include_str!("../../../compatibility/device-rotation.json")).unwrap();
    let row = data["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["case"] == "lost_update_reply" && r["attempts"] == 2)
        .unwrap();
    assert_eq!(row["distinct_candidates"], 2);
    assert_eq!(row["outcomes"], serde_json::json!(["error", "ok"]));
    // The lost-reply test above requires one staged/activated candidate instead.
}

#[test]
fn missing_current_key_can_be_replaced_but_missing_staged_record_never_resets_identity() {
    let f = Fixture::new();
    let mut host = Host::new();
    host.current = None;
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store
        .stage_device_rotation(store.token(), op(), &old().public_key().unwrap())
        .unwrap();
    host.lookup(&mut store);
    let a = store.issue_rotation_stage(store.token(), op()).unwrap();
    let state = host.stage(&a);
    store
        .finish_device_rotation(a, HostResult::State(state))
        .unwrap();
    let a = store.issue_rotation_lookup(store.token(), op()).unwrap();
    assert!(
        store
            .finish_device_rotation(a, HostResult::Absent { current: None })
            .is_err()
    );
    assert!(store.issue_rotation_stage(store.token(), op()).is_err());
    host.lookup(&mut store);
    let a = store
        .issue_rotation_activation(store.token(), op())
        .unwrap();
    let state = host.activate(&a);
    store
        .finish_device_rotation(a, HostResult::State(state))
        .unwrap();
    let a = store
        .issue_rotation_retirement(store.token(), op())
        .unwrap();
    let state = host.retire(&a);
    store
        .finish_device_rotation(a, HostResult::State(state))
        .unwrap();
}

impl Host {
    fn save(&self, path: &std::path::Path) {
        // This file models OS secret storage with synthetic keys, not the data DB.
        let value = serde_json::json!({"current":self.current,"old":self.old_item,"candidate":self.candidate,"reference":self.reference,"expected":self.expected.as_ref().map(|k|k.as_bytes().to_vec()),"retired":self.retired,"stages":self.stages,"activations":self.activations});
        fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
    }
    fn load(path: &std::path::Path) -> Self {
        let v: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let bytes =
            |field: &str| serde_json::from_value::<Option<Vec<u8>>>(v[field].clone()).unwrap();
        Self {
            current: bytes("current"),
            old_item: bytes("old"),
            candidate: bytes("candidate"),
            reference: v["reference"].as_str().map(str::to_owned),
            expected: bytes("expected").map(|b| DevicePublicKey::from_bytes(&b).unwrap()),
            retired: v["retired"].as_bool().unwrap(),
            stages: v["stages"].as_u64().unwrap() as usize,
            activations: v["activations"].as_u64().unwrap() as usize,
        }
    }
}
fn resume(store: &mut Store<'_, '_>, host: &mut Host) -> Rotation {
    for _ in 0..5 {
        let state = store
            .inspect_device_rotation(store.token(), op())
            .unwrap()
            .unwrap();
        if state.phase == Phase::Complete {
            return state;
        }
        let state = host.lookup(store);
        let (a, state) = match state.phase {
            Phase::Prepared | Phase::Staging => {
                let a = store.issue_rotation_stage(store.token(), op()).unwrap();
                let s = host.stage(&a);
                (a, s)
            }
            Phase::Staged => {
                let a = store
                    .issue_rotation_activation(store.token(), op())
                    .unwrap();
                let s = host.activate(&a);
                (a, s)
            }
            Phase::Activated => {
                let a = store
                    .issue_rotation_retirement(store.token(), op())
                    .unwrap();
                let s = host.retire(&a);
                (a, s)
            }
            Phase::Complete => return state,
            _ => panic!("lookup failed to reconcile"),
        };
        store
            .finish_device_rotation(a, HostResult::State(state))
            .unwrap();
    }
    panic!("rotation did not converge");
}

#[test]
fn every_rotation_write_boundary_rolls_back_or_recovers_one_host_candidate() {
    for point in 0..7 {
        for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
            let f = Fixture::new();
            let mut host = Host::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let mut pending = None;
            if point >= 1 {
                store
                    .stage_device_rotation(store.token(), op(), &old().public_key().unwrap())
                    .unwrap();
                host.lookup(&mut store);
            }
            if point >= 2 {
                let a = store.issue_rotation_stage(store.token(), op()).unwrap();
                let s = host.stage(&a);
                pending = Some((a, s));
            }
            if point >= 3 {
                let (a, s) = pending.take().unwrap();
                store
                    .finish_device_rotation(a, HostResult::State(s))
                    .unwrap();
            }
            if point >= 4 {
                let a = store
                    .issue_rotation_activation(store.token(), op())
                    .unwrap();
                let s = host.activate(&a);
                pending = Some((a, s));
            }
            if point >= 5 {
                let (a, s) = pending.take().unwrap();
                store
                    .finish_device_rotation(a, HostResult::State(s))
                    .unwrap();
            }
            if point >= 6 {
                let a = store
                    .issue_rotation_retirement(store.token(), op())
                    .unwrap();
                let s = host.retire(&a);
                pending = Some((a, s));
            }
            let before = f.scan();
            let host_path = f.dir.join("synthetic-secret-store.json");
            host.save(&host_path);
            store.failure = Some(failure);
            let failed = match point {
                0 => store
                    .stage_device_rotation(store.token(), op(), &old().public_key().unwrap())
                    .map(|_| ()),
                1 => store.issue_rotation_stage(store.token(), op()).map(|_| ()),
                3 => store
                    .issue_rotation_activation(store.token(), op())
                    .map(|_| ()),
                5 => store
                    .issue_rotation_retirement(store.token(), op())
                    .map(|_| ()),
                _ => {
                    let (a, s) = pending.take().unwrap();
                    store
                        .finish_device_rotation(a, HostResult::State(s))
                        .map(|_| ())
                }
            };
            assert!(failed.is_err(), "point {point} {failure:?}");
            store.failure = None;
            assert!(
                store
                    .issue_rotation_retirement(store.token(), op())
                    .is_err()
            );
            if failure != Failure::Commit {
                assert_eq!(f.scan(), before);
            } else {
                assert!(store.fenced);
            }
            drop(store);
            let mut host = Host::load(&host_path);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            if store
                .inspect_device_rotation(store.token(), op())
                .unwrap()
                .is_none()
            {
                store
                    .stage_device_rotation(store.token(), op(), &old().public_key().unwrap())
                    .unwrap();
            }
            assert_eq!(resume(&mut store, &mut host).phase, Phase::Complete);
            assert_eq!(host.stages, 1);
            assert_eq!(host.activations, 1);
            assert!(host.old_item.is_none());
            assert_eq!(store.control.state().unwrap().high_water, 50);
            drop(store);
            Store::open(&mut control, &f.path).unwrap();
        }
    }
}

#[test]
fn changed_candidate_reference_or_key_state_never_permits_retirement() {
    for fault in 0..6 {
        let f = Fixture::new();
        let mut host = Host::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        store
            .stage_device_rotation(store.token(), op(), &old().public_key().unwrap())
            .unwrap();
        host.lookup(&mut store);
        let a = store.issue_rotation_stage(store.token(), op()).unwrap();
        let state = host.stage(&a);
        store
            .finish_device_rotation(a, HostResult::State(state))
            .unwrap();
        if fault == 5 {
            let a = store
                .issue_rotation_activation(store.token(), op())
                .unwrap();
            let state = host.activate(&a);
            store
                .finish_device_rotation(a, HostResult::State(state))
                .unwrap();
        }
        let a = store.issue_rotation_lookup(store.token(), op()).unwrap();
        let mut state = host.snapshot();
        match fault {
            0 => state.reference.push('x'),
            1 => {
                state.expected_old = DevicePrivateKey::from_bytes(&[22; 32])
                    .unwrap()
                    .public_key()
                    .unwrap()
            }
            2 => {
                state.candidate = DevicePrivateKey::from_bytes(&[23; 32])
                    .unwrap()
                    .public_key()
                    .unwrap()
            }
            3 => {
                state.current = Some(
                    DevicePrivateKey::from_bytes(&[24; 32])
                        .unwrap()
                        .public_key()
                        .unwrap(),
                )
            }
            4 => {
                state.current = Some(state.candidate.clone());
                state.old_retired = true;
            }
            _ => state.current = Some(old().public_key().unwrap()),
        }
        let before = f.scan();
        assert!(
            store
                .finish_device_rotation(a, HostResult::State(state))
                .is_err()
        );
        assert_eq!(f.scan(), before);
        assert!(
            store
                .issue_rotation_retirement(store.token(), op())
                .is_err()
        );
        assert!(host.old_item.is_some());
        resume(&mut store, &mut host);
    }
}

#[test]
fn rotation_crash_child() {
    let Ok(path) = std::env::var("PHI_ROTATION_DATA") else {
        return;
    };
    let path = PathBuf::from(path);
    let step = std::env::var("PHI_ROTATION_STEP").unwrap();
    let mut host = Host::load(&path.with_file_name("synthetic-secret-store.json"));
    let mut lock = locking::AccountLock::acquire(path.parent().unwrap()).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    host.lookup(&mut store);
    let (a, state) = match step.as_str() {
        "stage" => {
            let a = store.issue_rotation_stage(store.token(), op()).unwrap();
            let s = host.stage(&a);
            (a, s)
        }
        "activate" => {
            let a = store
                .issue_rotation_activation(store.token(), op())
                .unwrap();
            let s = host.activate(&a);
            (a, s)
        }
        _ => {
            let a = store
                .issue_rotation_retirement(store.token(), op())
                .unwrap();
            let s = host.retire(&a);
            (a, s)
        }
    };
    host.save(&path.with_file_name("synthetic-secret-store.json"));
    if std::env::var("PHI_ROTATION_WHEN").unwrap() == "before_commit" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(71) }))
            .unwrap();
    }
    store
        .finish_device_rotation(a, HostResult::State(state))
        .unwrap();
    std::process::exit(72);
}

#[test]
fn process_exit_between_host_effect_and_core_receipt_recovers_without_replacement() {
    for step in ["stage", "activate", "retire"] {
        for when in ["before_commit", "before_ack"] {
            let f = Fixture::new();
            let mut host = Host::new();
            {
                let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
                let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
                let mut store = Store::open(&mut control, &f.path).unwrap();
                store
                    .stage_device_rotation(store.token(), op(), &old().public_key().unwrap())
                    .unwrap();
                if step != "stage" {
                    host.lookup(&mut store);
                    let a = store.issue_rotation_stage(store.token(), op()).unwrap();
                    let s = host.stage(&a);
                    store
                        .finish_device_rotation(a, HostResult::State(s))
                        .unwrap();
                }
                if step == "retire" {
                    let a = store
                        .issue_rotation_activation(store.token(), op())
                        .unwrap();
                    let s = host.activate(&a);
                    store
                        .finish_device_rotation(a, HostResult::State(s))
                        .unwrap();
                }
            }
            let host_path = f.dir.join("synthetic-secret-store.json");
            host.save(&host_path);
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "data::tests::rotation_tests::rotation_crash_child",
                    "--nocapture",
                ])
                .env("PHI_ROTATION_DATA", &f.path)
                .env("PHI_ROTATION_STEP", step)
                .env("PHI_ROTATION_WHEN", when)
                .output()
                .unwrap();
            assert_eq!(
                output.status.code(),
                Some(if when == "before_commit" { 71 } else { 72 }),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let mut host = Host::load(&host_path);
            let candidate = host.candidate.clone().unwrap();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            resume(&mut store, &mut host);
            assert_eq!(host.candidate, Some(candidate));
            assert_eq!(host.stages, 1);
            assert_eq!(host.activations, 1);
            assert!(host.old_item.is_none());
        }
    }
}

#[test]
fn sequential_rotations_allow_new_approval_identities_without_rewriting_earlier_roots() {
    let f = Fixture::new();
    let mut host = Host::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store
        .stage_device_rotation(store.token(), op(), &old().public_key().unwrap())
        .unwrap();
    complete(&mut store, &mut host);
    let first = host.snapshot().candidate;
    let approval1 = OperationId::from_bytes([234; 16]);
    assert_eq!(
        store
            .stage_legacy_approval(store.token(), approval1, &first, "one", "mac")
            .unwrap()
            .enrollment_epoch,
        2
    );
    store.cancel_approval(store.token(), approval1).unwrap();
    let second_op = OperationId::from_bytes([235; 16]);
    assert_eq!(
        store
            .stage_device_rotation(store.token(), second_op, &first)
            .unwrap()
            .enrollment_epoch,
        3
    );
    let mut second = Host::new();
    second.current = host.current.clone();
    second.old_item = host.current.clone();
    let a = store
        .issue_rotation_lookup(store.token(), second_op)
        .unwrap();
    store
        .finish_device_rotation(
            a,
            HostResult::Absent {
                current: second.current_public(),
            },
        )
        .unwrap();
    let a = store
        .issue_rotation_stage(store.token(), second_op)
        .unwrap();
    let s = second.stage(&a);
    store
        .finish_device_rotation(a, HostResult::State(s))
        .unwrap();
    let a = store
        .issue_rotation_activation(store.token(), second_op)
        .unwrap();
    let s = second.activate(&a);
    store
        .finish_device_rotation(a, HostResult::State(s))
        .unwrap();
    let a = store
        .issue_rotation_retirement(store.token(), second_op)
        .unwrap();
    let s = second.retire(&a);
    store
        .finish_device_rotation(a, HostResult::State(s))
        .unwrap();
    let approval2 = OperationId::from_bytes([236; 16]);
    assert!(
        store
            .stage_legacy_approval(store.token(), approval2, &first, "two", "mac")
            .is_err()
    );
    assert_eq!(
        store
            .stage_legacy_approval(
                store.token(),
                approval2,
                &second.snapshot().candidate,
                "two",
                "mac"
            )
            .unwrap()
            .enrollment_epoch,
        4
    );
    assert!(store.issue_approval_list(store.token(), approval1).is_err());
    assert_eq!(
        store
            .inspect_approval(store.token(), approval1)
            .unwrap()
            .unwrap()
            .device,
        first
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn account_mount_and_control_failures_fence_rotation_permits_and_callbacks() {
    let f = Fixture::new_named("a");
    let other = Fixture::new_named("b");
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let mut other_lock = locking::AccountLock::acquire(&other.dir).unwrap();
    let mut other_control = ControlStore::open(&mut other_lock, &other.identity).unwrap();
    let mut b = Store::open(&mut other_control, &other.path).unwrap();
    let ar = store
        .stage_device_rotation(store.token(), op(), &old().public_key().unwrap())
        .unwrap();
    let br = b
        .stage_device_rotation(b.token(), op(), &old().public_key().unwrap())
        .unwrap();
    assert_ne!(ar.reference, br.reference);
    let a = store.issue_rotation_lookup(store.token(), op()).unwrap();
    assert!(
        b.finish_device_rotation(a, HostResult::Absent { current: None })
            .is_err()
    );
    let a = store.issue_rotation_lookup(store.token(), op()).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .finish_device_rotation(a, HostResult::Absent { current: None })
            .is_err()
    );
    let host = Host::new();
    host.lookup(&mut store);
    let db = Connection::open(f.dir.join("control.sqlite")).unwrap();
    db.execute_batch("ALTER TABLE control_meta RENAME TO unavailable_control")
        .unwrap();
    assert!(store.issue_rotation_lookup(store.token(), op()).is_err());
    db.execute_batch("ALTER TABLE unavailable_control RENAME TO control_meta")
        .unwrap();
    assert!(store.issue_rotation_stage(store.token(), op()).is_err());
    let a = b.issue_rotation_lookup(b.token(), op()).unwrap();
    b.finish_device_rotation(
        a,
        HostResult::Absent {
            current: Some(old().public_key().unwrap()),
        },
    )
    .unwrap();
    let a = b.issue_rotation_stage(b.token(), op()).unwrap();
    let mut foreign = Host::new();
    let mut s = foreign.stage(&a);
    s.reference = ar.reference;
    assert!(b.finish_device_rotation(a, HostResult::State(s)).is_err());
    assert!(b.issue_rotation_activation(b.token(), op()).is_err());
}

#[test]
fn corrupt_rotation_state_is_preserved_and_cannot_restore_writer_admission() {
    for change in [
        "format_version=2",
        "stage=8",
        "stage=5",
        "enrollment_epoch=0",
        "security_generation=1",
        "target_identity=x'01'",
        "public_key_identity=zeroblob(32)",
        "expected_revision=0",
        "secret_reference='foreign'",
        "request_id='foreign'",
        "decision_digest=zeroblob(32)",
        "attempt_count=0,stage=2",
        "outcome=1",
        "evidence=cast(evidence||x'00' AS BLOB)",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        store
            .stage_device_rotation(store.token(), op(), &old().public_key().unwrap())
            .unwrap();
        drop(store);
        let db = f.connection();
        db.execute_batch(&format!("UPDATE lifecycle_journals SET {change} WHERE kind=9; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1")).unwrap();
        drop(db);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{change}");
        assert_eq!(before, f.scan());
    }
}
