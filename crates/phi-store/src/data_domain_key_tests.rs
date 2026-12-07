use super::registration_tests::{authorize, bootstrap, prepare};
use super::*;
use crate::data::{
    key_effects::{Intent, Phase, ReadResult, Target, WriteResult},
    registration::DeviceAuthorization,
};
use phi_core::{
    ids::ProfileUuid,
    keys::{self, DevicePrivateKey, SymmetricKey, bootstrap::Draft, profiles},
};

fn op(n: u8) -> OperationId {
    OperationId::from_bytes([n; 16])
}
fn setup(
    store: &mut Store<'_, '_>,
) -> (DevicePrivateKey, Draft, DeviceAuthorization, SymmetricKey) {
    let (private, draft, code) = prepare(store);
    store
        .confirm_bootstrap_recovery(store.token(), bootstrap(), code.expose(), &private)
        .unwrap();
    let (proof, ark) = authorize(store, &draft, &private);
    (private, draft, proof, ark)
}
fn state(store: &Store<'_, '_>) -> key_effects::Operation {
    store
        .inspect_key_operation(store.token(), op(20))
        .unwrap()
        .unwrap()
}
fn stage(store: &mut Store<'_, '_>, proof: &DeviceAuthorization, private: &DevicePrivateKey) {
    let result = store
        .stage_key_operation(store.token(), op(20), proof, &Intent::PhiDomain, private)
        .unwrap();
    assert_eq!(result.target, Target::PhiDomain);
}
fn read(
    store: &mut Store<'_, '_>,
    proof: &DeviceAuthorization,
    private: &DevicePrivateKey,
    result: ReadResult<'_>,
) -> Result<key_effects::Operation, Error> {
    let get = store.issue_key_read(store.token(), op(20), proof)?;
    assert_eq!(get.target(), &Target::PhiDomain);
    store.finish_key_read(get, result, private)
}
fn winner(ark: &SymmetricKey) -> Vec<u8> {
    profiles::seal(
        &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
        "ignored name",
        Some(true),
        ark,
    )
    .unwrap()
}

#[test]
fn native_domain_schedules_preserve_winner_payload_and_require_installable_keys() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../compatibility/domain-key.json")).unwrap();
    assert_eq!(fixture["cases"].as_array().unwrap().len(), 15);
    let mut count = 0;
    for row in fixture["cases"].as_array().unwrap().iter().filter(|r| {
        !r["repeat"].as_bool().unwrap()
            && !r["clear"].as_bool().unwrap()
            && !r["changeARK"].as_bool().unwrap()
    }) {
        count += 1;
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, draft, proof, ark) = setup(&mut store);
        if row["locked"].as_bool().unwrap() {
            // No fresh authorization remains; stored envelopes cannot supply it.
            authorize(&mut store, &draft, &private);
            assert!(
                store
                    .stage_key_operation(
                        store.token(),
                        op(20),
                        &proof,
                        &Intent::PhiDomain,
                        &private
                    )
                    .is_err()
            );
            continue;
        }
        stage(&mut store, &proof, &private);
        let mode = row["mode"].as_str().unwrap();
        if mode == "read-error" {
            assert_eq!(
                read(&mut store, &proof, &private, ReadResult::Unavailable)
                    .unwrap()
                    .phase,
                Phase::NeedsRead
            );
            assert!(
                store
                    .issue_key_write(store.token(), op(20), &proof)
                    .is_err()
            );
            continue;
        }
        let wrong = SymmetricKey::from_bytes(&[19; 32]).unwrap();
        let sealing = if row["wrongARK"].as_bool().unwrap() {
            &wrong
        } else {
            &ark
        };
        let bytes = match row["length"].as_u64().unwrap() {
            1 => {
                keys::seal_symmetric(br#"{"v":1,"key":"Ig==","name":"ignored"}"#, sealing).unwrap()
            }
            31 => keys::seal_symmetric(
                br#"{"v":1,"key":"IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIg==","name":"ignored"}"#,
                sealing,
            )
            .unwrap(),
            _ => profiles::seal(
                &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
                "ignored",
                row["default"].as_bool(),
                sealing,
            )
            .unwrap(),
        };
        let mut calls = vec!["get"];
        if mode == "existing" {
            let result = read(&mut store, &proof, &private, ReadResult::Envelope(&bytes));
            if row["wrongARK"].as_bool().unwrap() || row["length"].as_u64().unwrap() != 32 {
                assert!(result.is_err());
                assert!(
                    store
                        .open_key_payload(store.token(), op(20), &proof, &private)
                        .is_err()
                );
                continue;
            }
            assert_eq!(result.unwrap().phase, Phase::Ready);
            assert_eq!(
                store
                    .open_key_payload(store.token(), op(20), &proof, &private)
                    .unwrap()
                    .key()
                    .expose(),
                &[34; 32]
            );
        } else {
            read(&mut store, &proof, &private, ReadResult::Missing).unwrap();
            let post = store
                .issue_key_write(store.token(), op(20), &proof)
                .unwrap();
            calls.push("put");
            assert_eq!(post.target(), &Target::PhiDomain);
            assert_eq!(post.expected(), None);
            let candidate = post.envelope().to_vec();
            let opened = profiles::Payload::open(&candidate, &ark).unwrap();
            assert_eq!(opened.name(), "phi");
            assert_eq!(opened.is_default(), None);
            store
                .finish_key_write(
                    post,
                    if mode == "create" {
                        WriteResult::Applied
                    } else if mode == "write-error" {
                        WriteResult::Unavailable
                    } else {
                        WriteResult::Conflict
                    },
                )
                .unwrap();
            assert!(
                store
                    .open_key_payload(store.token(), op(20), &proof, &private)
                    .is_err()
            );
            if mode == "write-error" {
                assert_eq!(state(&store).phase, Phase::NeedsRead);
            } else if mode == "missing-winner" {
                calls.push("get");
                assert_eq!(
                    read(&mut store, &proof, &private, ReadResult::Missing)
                        .unwrap()
                        .phase,
                    Phase::NeedsWrite
                );
                assert!(
                    store
                        .open_key_payload(store.token(), op(20), &proof, &private)
                        .is_err()
                );
            } else {
                let adopted = if mode == "create" {
                    candidate.as_slice()
                } else {
                    calls.push("get");
                    bytes.as_slice()
                };
                read(&mut store, &proof, &private, ReadResult::Envelope(adopted)).unwrap();
                let key = store
                    .open_key_payload(store.token(), op(20), &proof, &private)
                    .unwrap();
                assert_eq!(
                    key.key().expose(),
                    if mode == "create" {
                        opened.key().expose()
                    } else {
                        &[34; 32]
                    }
                );
            }
        }
        // Native prefix; the common create acknowledgement requires an extra GET.
        assert_eq!(serde_json::to_value(calls).unwrap(), row["calls"]);
    }
    assert_eq!(count, 12);
}

#[test]
fn lost_domain_write_response_recovers_same_candidate_or_server_winner_after_reopen() {
    for server_created in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, draft, proof, ark) = setup(&mut store);
        stage(&mut store, &proof, &private);
        read(&mut store, &proof, &private, ReadResult::Missing).unwrap();
        let old = store
            .issue_key_write(store.token(), op(20), &proof)
            .unwrap();
        let bytes = old.envelope().to_vec();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(state(&store).phase, Phase::WriteUncertain);
        assert!(store.finish_key_write(old, WriteResult::Applied).is_err());
        let (proof, _) = authorize(&mut store, &draft, &private);
        assert!(
            store
                .issue_key_write(store.token(), op(20), &proof)
                .is_err()
        );
        if !server_created {
            read(&mut store, &proof, &private, ReadResult::Missing).unwrap();
            let retry = store
                .issue_key_write(store.token(), op(20), &proof)
                .unwrap();
            assert_eq!(retry.envelope(), bytes);
            assert_eq!(retry.expected(), None);
            store
                .finish_key_write(retry, WriteResult::Unavailable)
                .unwrap();
        }
        let winning = if server_created { winner(&ark) } else { bytes };
        read(&mut store, &proof, &private, ReadResult::Envelope(&winning)).unwrap();
        let expected = profiles::Payload::open(&winning, &ark).unwrap();
        assert_eq!(
            store
                .open_key_payload(store.token(), op(20), &proof, &private)
                .unwrap()
                .key()
                .expose(),
            expected.key().expose()
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (fresh, _) = authorize(&mut store, &draft, &private);
        assert_eq!(state(&store).phase, Phase::Ready);
        assert!(
            store
                .open_key_payload(store.token(), op(20), &fresh, &private)
                .is_err()
        );
        read(&mut store, &fresh, &private, ReadResult::Envelope(&winning)).unwrap();
        store
            .open_key_payload(store.token(), op(20), &fresh, &private)
            .unwrap();
    }
}

#[test]
fn domain_and_same_named_profile_have_distinct_targets_and_operation_identity() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, proof, ark) = setup(&mut store);
    stage(&mut store, &proof, &private);
    let intent = Intent::Adopt {
        profile: ProfileUuid::new("phi".into()).unwrap(),
        local_is_default: false,
    };
    assert!(matches!(
        store.stage_key_operation(store.token(), op(20), &proof, &intent, &private),
        Err(Error::OperationIdConflict)
    ));
    store
        .stage_key_operation(store.token(), op(21), &proof, &intent, &private)
        .unwrap();
    let a = store.issue_key_read(store.token(), op(20), &proof).unwrap();
    let b = store.issue_key_read(store.token(), op(21), &proof).unwrap();
    assert_ne!(a.target(), b.target());
    let domain = winner(&ark);
    let profile = profiles::seal(
        &SymmetricKey::from_bytes(&[35; 32]).unwrap(),
        "Profile",
        None,
        &ark,
    )
    .unwrap();
    store
        .finish_key_read(b, ReadResult::Envelope(&profile), &private)
        .unwrap();
    store
        .finish_key_read(a, ReadResult::Envelope(&domain), &private)
        .unwrap();
    assert_eq!(
        store
            .open_key_payload(store.token(), op(20), &proof, &private)
            .unwrap()
            .key()
            .expose(),
        &[34; 32]
    );
    assert_eq!(
        store
            .open_key_payload(store.token(), op(21), &proof, &private)
            .unwrap()
            .key()
            .expose(),
        &[35; 32]
    );
    for (n, kind) in [(20, 6), (21, 5)] {
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT kind FROM lifecycle_journals WHERE operation_uuid=?",
                    [op(n).as_bytes().as_slice()],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            kind
        );
    }
}

#[test]
fn one_live_domain_operation_per_epoch_and_cancellation_only_reconciles() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, proof, ark) = setup(&mut store);
    stage(&mut store, &proof, &private);
    stage(&mut store, &proof, &private);
    assert!(matches!(
        store.stage_key_operation(store.token(), op(21), &proof, &Intent::PhiDomain, &private),
        Err(Error::Busy)
    ));
    let before: i64 = store
        .db
        .query_row(
            "SELECT length(evidence) FROM lifecycle_journals WHERE kind=6",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let get = store.issue_key_read(store.token(), op(20), &proof).unwrap();
    store.cancel_key_operation(store.token(), op(20)).unwrap();
    assert!(
        store
            .finish_key_read(get, ReadResult::Missing, &private)
            .is_err()
    );
    assert_eq!(
        read(&mut store, &proof, &private, ReadResult::Missing)
            .unwrap()
            .phase,
        Phase::Missing
    );
    let after: i64 = store
        .db
        .query_row(
            "SELECT length(evidence) FROM lifecycle_journals WHERE kind=6",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(before, after, "cancelled absence must not mint a candidate");
    assert!(
        store
            .issue_key_write(store.token(), op(20), &proof)
            .is_err()
    );
    let bytes = winner(&ark);
    read(&mut store, &proof, &private, ReadResult::Envelope(&bytes)).unwrap();
    assert!(
        store
            .open_key_payload(store.token(), op(20), &proof, &private)
            .is_err()
    );
    store
        .stage_key_operation(store.token(), op(21), &proof, &Intent::PhiDomain, &private)
        .unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn the_domain_key_operation_of_a_registration_is_found_without_its_operation_id() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, proof, _) = setup(&mut store);
    let registration = store
        .bootstrap_registration(store.token(), bootstrap())
        .unwrap()
        .unwrap()
        .operation;
    let found = |store: &Store<'_, '_>| {
        store
            .domain_key_operation(store.token(), registration)
            .unwrap()
    };
    assert_eq!(found(&store), None);
    stage(&mut store, &proof, &private);
    assert_eq!(found(&store), Some(op(20)));
    // Another operation names no registration with a domain key.
    assert_eq!(
        store
            .domain_key_operation(store.token(), bootstrap())
            .unwrap(),
        None
    );
    // A cancelled operation is not the registration's domain key, and the
    // one that replaces it is.
    store.cancel_key_operation(store.token(), op(20)).unwrap();
    assert_eq!(found(&store), None);
    store
        .stage_key_operation(store.token(), op(21), &proof, &Intent::PhiDomain, &private)
        .unwrap();
    assert_eq!(found(&store), Some(op(21)));
    drop(store);
    // A new mount finds it, and the reading writes nothing.
    let store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan().digest();
    assert_eq!(
        store
            .domain_key_operation(store.token(), registration)
            .unwrap(),
        Some(op(21))
    );
    assert_eq!(f.scan().digest(), before);
}

#[test]
fn cached_payload_never_survives_authorization_failure_new_checks_or_account_change() {
    let f = Fixture::new();
    let other = Fixture::new_named("other-account");
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, draft, proof, ark) = setup(&mut store);
    stage(&mut store, &proof, &private);
    let bytes = winner(&ark);
    read(&mut store, &proof, &private, ReadResult::Envelope(&bytes)).unwrap();
    store
        .open_key_payload(store.token(), op(20), &proof, &private)
        .unwrap();
    let old = store.issue_key_read(store.token(), op(20), &proof).unwrap();
    let (new, _) = authorize(&mut store, &draft, &private);
    assert!(
        store
            .finish_key_read(old, ReadResult::Envelope(&bytes), &private)
            .is_err()
    );
    assert!(
        store
            .open_key_payload(store.token(), op(20), &proof, &private)
            .is_err()
    );
    assert!(
        store
            .open_key_payload(store.token(), op(20), &new, &private)
            .is_err()
    );
    read(&mut store, &new, &private, ReadResult::Envelope(&bytes)).unwrap();
    read(&mut store, &new, &private, ReadResult::Unauthorized).unwrap();
    assert!(
        store
            .open_key_payload(store.token(), op(20), &new, &private)
            .is_err()
    );
    let mut other_lock = locking::AccountLock::acquire(&other.dir).unwrap();
    let mut other_control = ControlStore::open(&mut other_lock, &other.identity).unwrap();
    let mut other_store = Store::open(&mut other_control, &other.path).unwrap();
    let (private_b, _, proof_b, _) = setup(&mut other_store);
    assert!(
        other_store
            .stage_key_operation(
                other_store.token(),
                op(20),
                &new,
                &Intent::PhiDomain,
                &private_b
            )
            .is_err()
    );
    stage(&mut other_store, &proof_b, &private_b);
    assert!(
        read(
            &mut other_store,
            &proof_b,
            &private_b,
            ReadResult::Envelope(&bytes)
        )
        .is_err()
    );
}

#[test]
fn domain_failure_boundaries_preserve_uncertainty_and_never_return_premature_permits() {
    for step in 0..7 {
        for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, draft, proof, ark) = setup(&mut store);
            if step > 0 {
                stage(&mut store, &proof, &private);
            }
            let get = if matches!(step, 2 | 6) {
                Some(store.issue_key_read(store.token(), op(20), &proof).unwrap())
            } else {
                None
            };
            if matches!(step, 3 | 4) {
                read(&mut store, &proof, &private, ReadResult::Missing).unwrap();
            }
            let post = if step == 4 {
                Some(
                    store
                        .issue_key_write(store.token(), op(20), &proof)
                        .unwrap(),
                )
            } else {
                None
            };
            let bytes = winner(&ark);
            let before = f.scan().digest();
            store.failure = Some(failure);
            let result = match step {
                0 => store
                    .stage_key_operation(
                        store.token(),
                        op(20),
                        &proof,
                        &Intent::PhiDomain,
                        &private,
                    )
                    .map(|_| ()),
                1 => store
                    .issue_key_read(store.token(), op(20), &proof)
                    .map(|_| ()),
                2 => store
                    .finish_key_read(get.unwrap(), ReadResult::Missing, &private)
                    .map(|_| ()),
                3 => store
                    .issue_key_write(store.token(), op(20), &proof)
                    .map(|_| ()),
                4 => store
                    .finish_key_write(post.unwrap(), WriteResult::Applied)
                    .map(|_| ()),
                5 => store
                    .cancel_key_operation(store.token(), op(20))
                    .map(|_| ()),
                _ => store
                    .finish_key_read(get.unwrap(), ReadResult::Envelope(&bytes), &private)
                    .map(|_| ()),
            };
            assert!(result.is_err(), "{step} {failure:?}");
            store.failure = None;
            assert!(
                store
                    .issue_key_write(store.token(), op(20), &proof)
                    .is_err()
            );
            assert!(
                store
                    .open_key_payload(store.token(), op(20), &proof, &private)
                    .is_err()
            );
            if failure != Failure::Commit {
                assert_eq!(f.scan().digest(), before);
            }
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (proof, _) = authorize(&mut store, &draft, &private);
            assert!(
                store
                    .issue_key_write(store.token(), op(20), &proof)
                    .is_err()
            );
            assert!(
                store
                    .open_key_payload(store.token(), op(20), &proof, &private)
                    .is_err()
            );
            if store
                .inspect_key_operation(store.token(), op(20))
                .unwrap()
                .is_some()
            {
                read(&mut store, &proof, &private, ReadResult::Envelope(&bytes)).unwrap();
                assert_eq!(
                    store
                        .open_key_payload(store.token(), op(20), &proof, &private)
                        .is_ok(),
                    !(step == 5 && failure == Failure::Commit)
                );
            }
        }
    }
}

#[test]
fn domain_dispatch_crash_child() {
    let Ok(path) = std::env::var("PHI_DOMAIN_KEY_CRASH_DATA") else {
        return;
    };
    let path = PathBuf::from(path);
    let mut lock = locking::AccountLock::acquire(path.parent().unwrap()).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let draft = store
        .inspect_bootstrap(store.token(), bootstrap())
        .unwrap()
        .unwrap()
        .draft;
    let private = DevicePrivateKey::from_bytes(&[101; 32]).unwrap();
    let (proof, _) = authorize(&mut store, &draft, &private);
    read(&mut store, &proof, &private, ReadResult::Missing).unwrap();
    if std::env::var("PHI_DOMAIN_KEY_CRASH_WHEN").unwrap() == "before_commit" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(71) }))
            .unwrap();
    }
    store
        .issue_key_write(store.token(), op(20), &proof)
        .unwrap();
    std::process::exit(72);
}

#[test]
fn actual_dispatch_process_exit_never_regenerates_domain_key_on_recovery() {
    for when in ["before_commit", "before_ack"] {
        let f = Fixture::new();
        let original;
        {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, _, proof, ark) = setup(&mut store);
            stage(&mut store, &proof, &private);
            read(&mut store, &proof, &private, ReadResult::Missing).unwrap();
            let post = store
                .issue_key_write(store.token(), op(20), &proof)
                .unwrap();
            original = post.envelope().to_vec();
            let payload = profiles::Payload::open(&original, &ark).unwrap();
            let stored: Vec<u8> = store
                .db
                .query_row(
                    "SELECT evidence FROM lifecycle_journals WHERE kind=6",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(
                !stored
                    .windows(32)
                    .any(|v| v == ark.expose() || v == payload.key().expose())
            );
            store
                .finish_key_write(post, WriteResult::Unavailable)
                .unwrap();
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "data::tests::domain_key_tests::domain_dispatch_crash_child",
                "--nocapture",
            ])
            .env("PHI_DOMAIN_KEY_CRASH_DATA", &f.path)
            .env("PHI_DOMAIN_KEY_CRASH_WHEN", when)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(if when == "before_commit" { 71 } else { 72 }),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            state(&store).phase,
            if when == "before_commit" {
                Phase::NeedsWrite
            } else {
                Phase::WriteUncertain
            }
        );
        let draft = store
            .inspect_bootstrap(store.token(), bootstrap())
            .unwrap()
            .unwrap()
            .draft;
        let private = DevicePrivateKey::from_bytes(&[101; 32]).unwrap();
        let (proof, _) = authorize(&mut store, &draft, &private);
        assert!(
            store
                .issue_key_write(store.token(), op(20), &proof)
                .is_err()
        );
        read(&mut store, &proof, &private, ReadResult::Missing).unwrap();
        let retry = store
            .issue_key_write(store.token(), op(20), &proof)
            .unwrap();
        assert_eq!(retry.envelope(), original);
        assert_eq!(store.control.state().unwrap().high_water, 50);
        for table in ["profile_mappings", "space_mappings", "sync_state"] {
            assert_eq!(
                store
                    .db
                    .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                        .get::<_, i64>(0))
                    .unwrap(),
                0
            );
        }
    }
}

#[test]
fn domain_namespace_and_single_operation_constraints_survive_rehashed_corruption() {
    for case in 0..5 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, _) = setup(&mut store);
        stage(&mut store, &proof, &private);
        drop(store);
        let db = f.connection();
        let mut id = op(20);
        match case {
            0 => {
                db.execute("UPDATE lifecycle_journals SET kind=5 WHERE kind=6", [])
                    .unwrap();
            }
            1 => {
                db.execute(
                    "UPDATE lifecycle_journals SET target_identity=X'506869' WHERE kind=6",
                    [],
                )
                .unwrap();
            }
            2 => {
                let mut bytes: Vec<u8> = db
                    .query_row(
                        "SELECT evidence FROM lifecycle_journals WHERE kind=6",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                bytes[b"phi-domain-key-operation-v1\0".len() + 16] = 1;
                db.execute(
                    "UPDATE lifecycle_journals SET evidence=? WHERE kind=6",
                    [bytes],
                )
                .unwrap();
            }
            3 => {
                id = op(21);
                db.execute("INSERT INTO lifecycle_journals SELECT ?,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome FROM lifecycle_journals WHERE kind=6",[id.as_bytes().as_slice()]).unwrap();
            }
            _ => {
                db.execute(
                    "UPDATE lifecycle_journals SET stage=5,attempt_count=1 WHERE kind=6",
                    [],
                )
                .unwrap();
            }
        }
        let (epoch,security,attempt,phase,target,evidence):(i64,i64,i64,i64,Vec<u8>,Vec<u8>)=db.query_row("SELECT enrollment_epoch,security_generation,attempt_count,stage,target_identity,evidence FROM lifecycle_journals WHERE operation_uuid=?",[id.as_bytes().as_slice()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).unwrap();
        let mut h = Sha256::new();
        h.update(b"phi-domain-key-journal-v1\0");
        h.update(id.as_bytes());
        for n in [epoch, security, attempt, phase] {
            h.update(n.to_be_bytes());
        }
        h.update((target.len() as u64).to_be_bytes());
        h.update(target);
        h.update(evidence);
        db.execute(
            "UPDATE lifecycle_journals SET decision_digest=? WHERE operation_uuid=?",
            params![h.finalize().as_slice(), id.as_bytes().as_slice()],
        )
        .unwrap();
        drop(db);
        let before = f.scan();
        control.save_checkpoint(&before).unwrap();
        assert!(
            Store::open(&mut control, &f.path).is_err(),
            "accepted case {case}"
        );
        assert_eq!(f.scan().digest(), before.digest());
    }
}
