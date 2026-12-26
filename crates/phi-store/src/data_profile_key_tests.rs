use super::registration_tests::{authorize, bootstrap, prepare};
use super::*;
use crate::data::{
    key_effects::{Intent, Phase, ReadResult, WriteResult},
    registration::DeviceAuthorization,
};
use phi_core::{
    ids::ProfileUuid,
    keys::{self, DevicePrivateKey, SymmetricKey, bootstrap::Draft, profiles},
};

fn op(n: u8) -> OperationId {
    OperationId::from_bytes([n; 16])
}
fn register() -> Intent {
    Intent::Register {
        name: "Local\0设备".into(),
        is_default: false,
    }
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
fn state(store: &Store<'_, '_>, n: u8) -> key_effects::Operation {
    store
        .inspect_key_operation(store.token(), op(n))
        .unwrap()
        .unwrap()
}
fn read(
    store: &mut Store<'_, '_>,
    n: u8,
    proof: &DeviceAuthorization,
    private: &DevicePrivateKey,
    result: ReadResult<'_>,
) -> Result<key_effects::Operation, Error> {
    let get = store.issue_key_read(store.token(), op(n), proof)?;
    store.finish_key_read(get, result, private)
}
fn remote(ark: &SymmetricKey, flag: Option<bool>) -> Vec<u8> {
    profiles::seal(
        &SymmetricKey::from_bytes(&[42; 32]).unwrap(),
        "Remote",
        flag,
        ark,
    )
    .unwrap()
}
fn backfill(store: &Store<'_, '_>, local: &str) -> Intent {
    // Synthetic mapping established before the operation; production mappings
    // remain the separate enrollment transaction, not this key handler.
    if local != "Default" {
        store
            .db
            .execute(
                "INSERT INTO profiles VALUES(?,'ordinary-guid',NULL,NULL,NULL,0,0,0)",
                [local],
            )
            .unwrap();
    }
    store
        .db
        .execute(
            "INSERT INTO profile_mappings VALUES(?,?,1,0)",
            params![local, b"remote".as_slice()],
        )
        .unwrap();
    Intent::BackfillDefault {
        profile: ProfileUuid::new("remote".into()).unwrap(),
        local: LocalProfileId::new(local.into()).unwrap(),
    }
}

#[test]
fn recovery_confirmation_is_required_and_key_effects_do_not_grant_mapping_or_pairing() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, draft, code) = prepare(&mut store);
    let (proof, ark) = authorize(&mut store, &draft, &private);
    assert!(matches!(
        store.stage_key_operation(store.token(), op(1), &proof, &register(), &private),
        Err(Error::RecoveryRequired)
    ));
    store
        .confirm_bootstrap_recovery(store.token(), bootstrap(), code.expose(), &private)
        .unwrap();
    let initial = store
        .stage_key_operation(store.token(), op(1), &proof, &register(), &private)
        .unwrap();
    assert_eq!(
        store
            .stage_key_operation(store.token(), op(1), &proof, &register(), &private)
            .unwrap(),
        initial
    );
    assert!(matches!(
        store.stage_key_operation(
            store.token(),
            op(1),
            &proof,
            &Intent::Register {
                name: "changed".into(),
                is_default: false
            },
            &private
        ),
        Err(Error::OperationIdConflict)
    ));
    assert!(store.issue_key_write(store.token(), op(1), &proof).is_err());
    assert_eq!(
        read(&mut store, 1, &proof, &private, ReadResult::Unavailable)
            .unwrap()
            .phase,
        Phase::NeedsRead
    );
    assert!(store.issue_key_write(store.token(), op(1), &proof).is_err());
    assert_eq!(
        read(&mut store, 1, &proof, &private, ReadResult::Missing)
            .unwrap()
            .phase,
        Phase::NeedsWrite
    );
    let post = store.issue_key_write(store.token(), op(1), &proof).unwrap();
    assert_eq!(post.target(), &initial.target);
    assert_eq!(post.expected(), None);
    let bytes = post.envelope().to_vec();
    let payload = profiles::Payload::open(&bytes, &ark).unwrap();
    assert_eq!(payload.name(), "Local\0设备");
    assert_eq!(payload.is_default(), Some(false));
    assert_eq!(
        store
            .finish_key_write(post, WriteResult::Applied)
            .unwrap()
            .phase,
        Phase::NeedsRead
    );
    assert!(
        store
            .open_key_payload(store.token(), op(1), &proof, &private)
            .is_err()
    );
    read(
        &mut store,
        1,
        &proof,
        &private,
        ReadResult::Envelope(&bytes),
    )
    .unwrap();
    assert_eq!(
        store
            .open_key_payload(store.token(), op(1), &proof, &private)
            .unwrap()
            .key()
            .expose(),
        payload.key().expose()
    );
    let stored: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE operation_uuid=?",
            [op(1).as_bytes().as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        !stored
            .windows(32)
            .any(|v| v == payload.key().expose() || v == ark.expose())
    );
    for table in [
        "profile_mappings",
        "space_mappings",
        "sync_state",
        "command_receipts",
    ] {
        assert_eq!(
            store
                .db
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
    assert_eq!(store.control.state().unwrap().high_water, 50);
}

#[test]
fn uncertain_create_restarts_with_fresh_reads_and_exact_ciphertext_without_rotation() {
    for inserted in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, draft, proof, _) = setup(&mut store);
        store
            .stage_key_operation(store.token(), op(2), &proof, &register(), &private)
            .unwrap();
        read(&mut store, 2, &proof, &private, ReadResult::Missing).unwrap();
        let old = store.issue_key_write(store.token(), op(2), &proof).unwrap();
        let target = old.target().clone();
        let bytes = old.envelope().to_vec();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(state(&store, 2).phase, Phase::WriteUncertain);
        assert!(store.finish_key_write(old, WriteResult::Applied).is_err());
        assert!(store.issue_key_write(store.token(), op(2), &proof).is_err());
        let (proof, _) = authorize(&mut store, &draft, &private);
        assert!(store.issue_key_write(store.token(), op(2), &proof).is_err());
        if !inserted {
            read(&mut store, 2, &proof, &private, ReadResult::Missing).unwrap();
            let retry = store.issue_key_write(store.token(), op(2), &proof).unwrap();
            assert_eq!(retry.target(), &target);
            assert_eq!(retry.envelope(), bytes);
            assert_eq!(retry.expected(), None);
            store
                .finish_key_write(retry, WriteResult::Unavailable)
                .unwrap();
        }
        read(
            &mut store,
            2,
            &proof,
            &private,
            ReadResult::Envelope(&bytes),
        )
        .unwrap();
        store
            .open_key_payload(store.token(), op(2), &proof, &private)
            .unwrap();
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(state(&store, 2).phase, Phase::Ready);
        assert!(
            store
                .open_key_payload(store.token(), op(2), &proof, &private)
                .is_err()
        );
    }
}

#[test]
fn create_conflict_uses_authenticated_winner_and_never_replaces_existing_key() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, proof, ark) = setup(&mut store);
    let winner = remote(&ark, Some(false));
    store
        .stage_key_operation(store.token(), op(3), &proof, &register(), &private)
        .unwrap();
    read(&mut store, 3, &proof, &private, ReadResult::Missing).unwrap();
    let post = store.issue_key_write(store.token(), op(3), &proof).unwrap();
    assert_ne!(post.envelope(), winner);
    store.finish_key_write(post, WriteResult::Conflict).unwrap();
    read(
        &mut store,
        3,
        &proof,
        &private,
        ReadResult::Envelope(&winner),
    )
    .unwrap();
    let key = store
        .open_key_payload(store.token(), op(3), &proof, &private)
        .unwrap();
    assert_eq!(key.key().expose(), &[42; 32]);
    assert_eq!(key.name(), "Remote");
    assert!(store.issue_key_write(store.token(), op(3), &proof).is_err());
}

#[test]
fn adoption_preserves_three_state_default_semantics_and_rejects_short_or_unauthenticated_keys() {
    for default in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let intent = Intent::Adopt {
            profile: ProfileUuid::new("Opaque\0目标".into()).unwrap(),
            local_is_default: default,
        };
        store
            .stage_key_operation(store.token(), op(4), &proof, &intent, &private)
            .unwrap();
        assert_eq!(
            read(&mut store, 4, &proof, &private, ReadResult::Missing)
                .unwrap()
                .phase,
            Phase::Missing
        );
        assert!(store.issue_key_write(store.token(), op(4), &proof).is_err());
        for flag in [None, Some(false), Some(true)] {
            let bytes = remote(&ark, flag);
            let result = read(
                &mut store,
                4,
                &proof,
                &private,
                ReadResult::Envelope(&bytes),
            );
            if default && flag == Some(false) {
                assert!(matches!(result, Err(Error::ProfileDefaultMismatch)));
            } else {
                assert_eq!(result.unwrap().phase, Phase::Ready);
                assert_eq!(
                    store
                        .open_key_payload(store.token(), op(4), &proof, &private)
                        .unwrap()
                        .is_default(),
                    flag
                );
            }
        }
        let short = keys::seal_symmetric(br#"{"v":1,"key":"AQ==","name":"short"}"#, &ark).unwrap();
        let wrong = remote(&SymmetricKey::from_bytes(&[99; 32]).unwrap(), None);
        for bytes in [
            &short[..],
            &wrong[..],
            &[1; 28][..],
            &[1; 4097][..],
            &[2; 32][..],
        ] {
            assert!(read(&mut store, 4, &proof, &private, ReadResult::Envelope(bytes)).is_err());
            assert!(
                store
                    .open_key_payload(store.token(), op(4), &proof, &private)
                    .is_err()
            );
        }
    }
}

#[test]
fn cas_retries_preserve_exact_candidate_across_restart_then_rebase_on_changed_ciphertext() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, draft, proof, ark) = setup(&mut store);
    let intent = backfill(&store, "Default");
    let original=keys::seal_symmetric(br#"{"v":1,"key":"KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=","name":"Remote","future":{"n":9007199254740993},"ratio":1.2300}"#,&ark).unwrap();
    store
        .stage_key_operation(store.token(), op(5), &proof, &intent, &private)
        .unwrap();
    read(
        &mut store,
        5,
        &proof,
        &private,
        ReadResult::Envelope(&original),
    )
    .unwrap();
    let old = store.issue_key_write(store.token(), op(5), &proof).unwrap();
    assert_eq!(old.expected(), Some(original.as_slice()));
    let candidate = old.envelope().to_vec();
    let plain = keys::open_symmetric(&candidate, &ark).unwrap();
    let text = std::str::from_utf8(plain.expose()).unwrap();
    assert!(text.contains("9007199254740993"));
    assert!(text.contains("1.2300"));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(store.finish_key_write(old, WriteResult::Applied).is_err());
    let (proof, _) = authorize(&mut store, &draft, &private);
    read(
        &mut store,
        5,
        &proof,
        &private,
        ReadResult::Envelope(&original),
    )
    .unwrap();
    let retry = store.issue_key_write(store.token(), op(5), &proof).unwrap();
    assert_eq!(retry.envelope(), candidate);
    assert_eq!(retry.expected(), Some(original.as_slice()));
    store
        .finish_key_write(retry, WriteResult::Conflict)
        .unwrap();
    let changed = profiles::seal(
        &SymmetricKey::from_bytes(&[42; 32]).unwrap(),
        "Changed",
        None,
        &ark,
    )
    .unwrap();
    read(
        &mut store,
        5,
        &proof,
        &private,
        ReadResult::Envelope(&changed),
    )
    .unwrap();
    let retry = store.issue_key_write(store.token(), op(5), &proof).unwrap();
    assert_eq!(retry.expected(), Some(changed.as_slice()));
    assert_ne!(retry.envelope(), candidate);
    let payload = profiles::Payload::open(retry.envelope(), &ark).unwrap();
    assert_eq!(payload.name(), "Changed");
    assert_eq!(payload.key().expose(), &[42; 32]);
    assert_eq!(payload.is_default(), Some(true));
    let successful = retry.envelope().to_vec();
    store
        .finish_key_write(retry, WriteResult::Conflict)
        .unwrap();
    assert_eq!(state(&store, 5).phase, Phase::Contended);
    assert_eq!(
        read(
            &mut store,
            5,
            &proof,
            &private,
            ReadResult::Envelope(&changed)
        )
        .unwrap()
        .phase,
        Phase::Contended
    );
    assert!(store.issue_key_write(store.token(), op(5), &proof).is_err());
    assert_eq!(
        read(
            &mut store,
            5,
            &proof,
            &private,
            ReadResult::Envelope(&successful)
        )
        .unwrap()
        .phase,
        Phase::Ready
    );
    store
        .open_key_payload(store.token(), op(5), &proof, &private)
        .unwrap();
}

#[test]
fn default_backfill_is_monotonic_and_ordinary_profiles_only_fill_missing_flags() {
    for local in ["Default", "Ordinary"] {
        for flag in [None, Some(false), Some(true)] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, _, proof, ark) = setup(&mut store);
            let intent = backfill(&store, local);
            let bytes = remote(&ark, flag);
            store
                .stage_key_operation(store.token(), op(6), &proof, &intent, &private)
                .unwrap();
            let change = flag.is_none() || (local == "Default" && flag == Some(false));
            assert_eq!(
                read(
                    &mut store,
                    6,
                    &proof,
                    &private,
                    ReadResult::Envelope(&bytes)
                )
                .unwrap()
                .phase,
                if change {
                    Phase::NeedsWrite
                } else {
                    Phase::Ready
                }
            );
            if change {
                let post = store.issue_key_write(store.token(), op(6), &proof).unwrap();
                let value = profiles::Payload::open(post.envelope(), &ark).unwrap();
                assert_eq!(value.is_default(), Some(local == "Default"));
                assert_eq!(value.key().expose(), &[42; 32]);
            } else {
                assert!(store.issue_key_write(store.token(), op(6), &proof).is_err());
            }
        }
    }
}

#[test]
fn remapping_or_changing_local_profile_invalidates_all_backfill_effect_boundaries() {
    let mutations = [
        "UPDATE profile_mappings SET global_uuid=X'6f74686572'",
        "UPDATE profile_mappings SET mapping_revision=2",
        "UPDATE profile_mappings SET provenance=1",
        "UPDATE profiles SET guid='changed'",
        "UPDATE profiles SET revision=1",
        "UPDATE profiles SET availability=1",
        "DELETE FROM profile_mappings",
    ];
    for sql in mutations {
        for step in 0..4 {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, _, proof, ark) = setup(&mut store);
            let intent = backfill(&store, "Default");
            let bytes = remote(&ark, if step == 3 { Some(true) } else { None });
            store
                .stage_key_operation(store.token(), op(7), &proof, &intent, &private)
                .unwrap();
            let get = if step == 1 {
                Some(store.issue_key_read(store.token(), op(7), &proof).unwrap())
            } else {
                None
            };
            if step >= 2 {
                read(
                    &mut store,
                    7,
                    &proof,
                    &private,
                    ReadResult::Envelope(&bytes),
                )
                .unwrap();
            }
            store.db.execute(sql, []).unwrap();
            let result = match step {
                0 => store
                    .issue_key_read(store.token(), op(7), &proof)
                    .map(|_| ()),
                1 => store
                    .finish_key_read(get.unwrap(), ReadResult::Envelope(&bytes), &private)
                    .map(|_| ()),
                2 => store
                    .issue_key_write(store.token(), op(7), &proof)
                    .map(|_| ()),
                _ => store
                    .open_key_payload(store.token(), op(7), &proof, &private)
                    .map(|_| ()),
            };
            assert!(
                matches!(result, Err(Error::StaleSession)),
                "{sql} at {step}: {result:?}"
            );
        }
    }
}

#[test]
fn cancellation_retains_uncertainty_and_only_allows_read_only_reconciliation() {
    for sent in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, draft, proof, ark) = setup(&mut store);
        let bytes = remote(&ark, None);
        store
            .stage_key_operation(store.token(), op(8), &proof, &register(), &private)
            .unwrap();
        read(&mut store, 8, &proof, &private, ReadResult::Missing).unwrap();
        let old = if sent {
            Some(store.issue_key_write(store.token(), op(8), &proof).unwrap())
        } else {
            None
        };
        let state = store.cancel_key_operation(store.token(), op(8)).unwrap();
        assert!(state.cancelled);
        assert_eq!(
            state.phase,
            if sent {
                Phase::WriteUncertain
            } else {
                Phase::NeedsWrite
            }
        );
        if let Some(old) = old {
            assert!(store.finish_key_write(old, WriteResult::Applied).is_err());
        }
        read(&mut store, 8, &proof, &private, ReadResult::Missing).unwrap();
        assert!(store.issue_key_write(store.token(), op(8), &proof).is_err());
        read(
            &mut store,
            8,
            &proof,
            &private,
            ReadResult::Envelope(&bytes),
        )
        .unwrap();
        assert!(
            store
                .open_key_payload(store.token(), op(8), &proof, &private)
                .is_err()
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (proof, _) = authorize(&mut store, &draft, &private);
        assert!(
            store
                .stage_key_operation(store.token(), op(8), &proof, &register(), &private)
                .unwrap()
                .cancelled
        );
        read(
            &mut store,
            8,
            &proof,
            &private,
            ReadResult::Envelope(&bytes),
        )
        .unwrap();
        assert!(
            store
                .open_key_payload(store.token(), op(8), &proof, &private)
                .is_err()
        );
    }
}

#[test]
fn per_operation_reads_are_independent_but_auth_refresh_and_unauthorized_fence_all() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, draft, proof, ark) = setup(&mut store);
    let bytes = remote(&ark, None);
    for n in [9, 10] {
        store
            .stage_key_operation(store.token(), op(n), &proof, &register(), &private)
            .unwrap();
    }
    let a = store.issue_key_read(store.token(), op(9), &proof).unwrap();
    let b = store.issue_key_read(store.token(), op(10), &proof).unwrap();
    store
        .finish_key_read(b, ReadResult::Envelope(&bytes), &private)
        .unwrap();
    store
        .finish_key_read(a, ReadResult::Envelope(&bytes), &private)
        .unwrap();
    for n in [9, 10] {
        store
            .open_key_payload(store.token(), op(n), &proof, &private)
            .unwrap();
    }
    let old = store.issue_key_read(store.token(), op(9), &proof).unwrap();
    read(&mut store, 10, &proof, &private, ReadResult::Unauthorized).unwrap();
    assert!(
        store
            .finish_key_read(old, ReadResult::Envelope(&bytes), &private)
            .is_err()
    );
    for n in [9, 10] {
        assert!(
            store
                .open_key_payload(store.token(), op(n), &proof, &private)
                .is_err()
        );
    }
    let (fresh, _) = authorize(&mut store, &draft, &private);
    let old = store.issue_key_read(store.token(), op(9), &fresh).unwrap();
    let (newest, _) = authorize(&mut store, &draft, &private);
    assert!(
        store
            .finish_key_read(old, ReadResult::Envelope(&bytes), &private)
            .is_err()
    );
    read(
        &mut store,
        9,
        &newest,
        &private,
        ReadResult::Envelope(&bytes),
    )
    .unwrap();
    store
        .open_key_payload(store.token(), op(9), &newest, &private)
        .unwrap();
}

#[test]
fn all_journal_boundaries_roll_back_or_reopen_without_restoring_effect_permits() {
    for step in 0..7 {
        for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, draft, proof, ark) = setup(&mut store);
            let bytes = remote(&ark, None);
            if step > 0 {
                store
                    .stage_key_operation(store.token(), op(11), &proof, &register(), &private)
                    .unwrap();
            }
            let get = if matches!(step, 2 | 6) {
                Some(store.issue_key_read(store.token(), op(11), &proof).unwrap())
            } else {
                None
            };
            if matches!(step, 3 | 4) {
                read(&mut store, 11, &proof, &private, ReadResult::Missing).unwrap();
            }
            let post = if step == 4 {
                Some(
                    store
                        .issue_key_write(store.token(), op(11), &proof)
                        .unwrap(),
                )
            } else {
                None
            };
            let before = f.scan().digest();
            store.failure = Some(failure);
            let result = match step {
                0 => store
                    .stage_key_operation(store.token(), op(11), &proof, &register(), &private)
                    .map(|_| ()),
                1 => store
                    .issue_key_read(store.token(), op(11), &proof)
                    .map(|_| ()),
                2 => store
                    .finish_key_read(get.unwrap(), ReadResult::Missing, &private)
                    .map(|_| ()),
                3 => store
                    .issue_key_write(store.token(), op(11), &proof)
                    .map(|_| ()),
                4 => store
                    .finish_key_write(post.unwrap(), WriteResult::Applied)
                    .map(|_| ()),
                5 => store
                    .cancel_key_operation(store.token(), op(11))
                    .map(|_| ()),
                _ => store
                    .finish_key_read(get.unwrap(), ReadResult::Envelope(&bytes), &private)
                    .map(|_| ()),
            };
            assert!(result.is_err(), "step {step} {failure:?}");
            store.failure = None;
            assert!(
                store
                    .issue_key_write(store.token(), op(11), &proof)
                    .is_err()
            );
            assert!(
                store
                    .open_key_payload(store.token(), op(11), &proof, &private)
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
                    .issue_key_write(store.token(), op(11), &proof)
                    .is_err()
            );
            assert!(
                store
                    .open_key_payload(store.token(), op(11), &proof, &private)
                    .is_err()
            );
            if let Some(j) = store.inspect_key_operation(store.token(), op(11)).unwrap() {
                assert_eq!(j.cancelled, step == 5 && failure == Failure::Commit);
                read(
                    &mut store,
                    11,
                    &proof,
                    &private,
                    ReadResult::Envelope(&bytes),
                )
                .unwrap();
                assert_eq!(
                    store
                        .open_key_payload(store.token(), op(11), &proof, &private)
                        .is_ok(),
                    !j.cancelled
                );
            } else {
                assert_eq!(step, 0);
                assert_ne!(failure, Failure::Commit);
            }
        }
    }
}

#[test]
fn commit_abort_and_failed_cancellation_retire_inflight_handles_before_persistence() {
    for fail_cancel in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let bytes = remote(&ark, None);
        store
            .stage_key_operation(store.token(), op(12), &proof, &register(), &private)
            .unwrap();
        let old = store.issue_key_read(store.token(), op(12), &proof).unwrap();
        let before = f.scan().digest();
        store.db.commit_hook(Some(|| true)).unwrap();
        if fail_cancel {
            assert!(store.cancel_key_operation(store.token(), op(12)).is_err());
        } else {
            assert!(store.issue_key_read(store.token(), op(12), &proof).is_err());
        }
        store.db.commit_hook(None::<fn() -> bool>).unwrap();
        assert_eq!(f.scan().digest(), before);
        assert!(
            store
                .finish_key_read(old, ReadResult::Envelope(&bytes), &private)
                .is_err()
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert!(!state(&store, 12).cancelled);
    }
}

#[test]
fn service_cipher_budget_rejects_escaped_names_before_staging_or_effects() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, proof, _) = setup(&mut store);
    let before = f.scan().digest();
    for name in ["a".repeat(4097), "\0".repeat(1000)] {
        assert!(
            store
                .stage_key_operation(
                    store.token(),
                    op(13),
                    &proof,
                    &Intent::Register {
                        name,
                        is_default: false
                    },
                    &private
                )
                .is_err()
        );
        assert_eq!(f.scan().digest(), before);
    }
}

#[test]
fn all_native_backfill_schedules_match_final_metadata_and_bounded_cas_outcomes() {
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../compatibility/profile-envelopes.json"
    ))
    .unwrap();
    let mut count = 0;
    for row in reference["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["kind"] == "backfill")
    {
        count += 1;
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, draft, proof, ark) = setup(&mut store);
        let intent = backfill(
            &store,
            if row["desired"].as_bool().unwrap() {
                "Default"
            } else {
                "Ordinary"
            },
        );
        store
            .stage_key_operation(store.token(), op(14), &proof, &intent, &private)
            .unwrap();
        let mut bytes =
            keys::seal_symmetric(row["plain"].as_str().unwrap().as_bytes(), &ark).unwrap();
        if !row["current"].as_bool().unwrap() {
            authorize(&mut store, &draft, &private);
            assert!(store.issue_key_read(store.token(), op(14), &proof).is_err());
            continue;
        }
        if row["missing"].as_bool().unwrap() {
            assert_eq!(
                read(&mut store, 14, &proof, &private, ReadResult::Missing)
                    .unwrap()
                    .phase,
                Phase::Missing
            );
            continue;
        }
        let mut calls = Vec::new();
        let conflicts = row["conflicts"].as_u64().unwrap();
        let mut writes = 0;
        loop {
            calls.push("get");
            let result = read(
                &mut store,
                14,
                &proof,
                &private,
                ReadResult::Envelope(&bytes),
            )
            .unwrap();
            if result.phase == Phase::Ready {
                break;
            }
            assert_eq!(result.phase, Phase::NeedsWrite);
            let post = store
                .issue_key_write(store.token(), op(14), &proof)
                .unwrap();
            calls.push("cas");
            assert_eq!(post.expected(), Some(bytes.as_slice()));
            writes += 1;
            if writes <= conflicts {
                let after = store.finish_key_write(post, WriteResult::Conflict).unwrap();
                if after.phase == Phase::Contended {
                    assert_eq!(row["error"], "metadataConflict");
                    break;
                }
            } else {
                bytes = post.envelope().to_vec();
                store.finish_key_write(post, WriteResult::Applied).unwrap();
                // The common protocol adds an acknowledged-write verification GET;
                // compare the native call prefix separately from this stronger gate.
                assert!(
                    store
                        .open_key_payload(store.token(), op(14), &proof, &private)
                        .is_err()
                );
                read(
                    &mut store,
                    14,
                    &proof,
                    &private,
                    ReadResult::Envelope(&bytes),
                )
                .unwrap();
                break;
            }
        }
        assert_eq!(serde_json::to_value(calls).unwrap(), row["calls"]);
        let plain = keys::open_symmetric(&bytes, &ark).unwrap();
        let after: serde_json::Value = serde_json::from_slice(plain.expose()).unwrap();
        assert_eq!(after, row["after"]);
        assert_eq!(
            store
                .open_key_payload(store.token(), op(14), &proof, &private)
                .is_ok(),
            row.get("error").is_none()
        );
    }
    assert_eq!(count, 44);
}

#[test]
fn profile_key_crash_child() {
    let Ok(path) = std::env::var("PHI_PROFILE_KEY_CRASH_DATA") else {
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
    read(&mut store, 15, &proof, &private, ReadResult::Missing).unwrap();
    if std::env::var("PHI_PROFILE_KEY_CRASH_WHEN").unwrap() == "before_commit" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(71) }))
            .unwrap();
    }
    store
        .issue_key_write(store.token(), op(15), &proof)
        .unwrap();
    std::process::exit(72);
}

#[test]
fn process_exit_during_dispatch_preserves_exact_profile_key_candidate() {
    for when in ["before_commit", "before_ack"] {
        let f = Fixture::new();
        let original;
        {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, _, proof, _) = setup(&mut store);
            store
                .stage_key_operation(store.token(), op(15), &proof, &register(), &private)
                .unwrap();
            read(&mut store, 15, &proof, &private, ReadResult::Missing).unwrap();
            let post = store
                .issue_key_write(store.token(), op(15), &proof)
                .unwrap();
            original = post.envelope().to_vec();
            store
                .finish_key_write(post, WriteResult::Unavailable)
                .unwrap();
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "data::tests::profile_key_tests::profile_key_crash_child",
                "--nocapture",
            ])
            .env("PHI_PROFILE_KEY_CRASH_DATA", &f.path)
            .env("PHI_PROFILE_KEY_CRASH_WHEN", when)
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
            state(&store, 15).phase,
            if when == "before_commit" {
                Phase::NeedsWrite
            } else {
                Phase::WriteUncertain
            }
        );
        assert_eq!(
            state(&store, 15).writes,
            if when == "before_commit" { 1 } else { 2 }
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
                .issue_key_write(store.token(), op(15), &proof)
                .is_err()
        );
        read(&mut store, 15, &proof, &private, ReadResult::Missing).unwrap();
        let retry = store
            .issue_key_write(store.token(), op(15), &proof)
            .unwrap();
        assert_eq!(retry.envelope(), original);
    }
}

#[test]
fn corrupt_rehashed_journals_and_unknown_formats_refuse_mount_without_erasing_evidence() {
    for case in 0..17 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, _) = setup(&mut store);
        store
            .stage_key_operation(store.token(), op(16), &proof, &register(), &private)
            .unwrap();
        drop(store);
        let db = f.connection();
        let magic = b"phi-profile-key-operation-v1\0".len();
        let mut evidence: Vec<u8> = db
            .query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=5",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let sql = match case {
            0 => "UPDATE lifecycle_journals SET format_version=2 WHERE kind=5",
            1 => "UPDATE lifecycle_journals SET kind=7 WHERE kind=5",
            2 => "UPDATE lifecycle_journals SET stage=4 WHERE kind=5", // no observed envelope
            3 => "UPDATE lifecycle_journals SET stage=3 WHERE kind=5", // no write dispatch
            4 => "UPDATE lifecycle_journals SET stage=99 WHERE kind=5",
            5 => "UPDATE lifecycle_journals SET target_identity=X'77726f6e67' WHERE kind=5",
            6 => "UPDATE lifecycle_journals SET security_generation=1 WHERE kind=5",
            7 => "UPDATE lifecycle_journals SET enrollment_epoch=9 WHERE kind=5",
            8 => "UPDATE lifecycle_journals SET expected_revision=1 WHERE kind=5",
            9 => "UPDATE lifecycle_journals SET outcome=1 WHERE kind=5",
            10 => {
                evidence[magic + 16] = 9;
                ""
            } // unknown intent
            11 => {
                evidence[magic + 17] = 2;
                ""
            } // non-boolean role
            12 => {
                evidence[magic + 19] = 2;
                ""
            } // write effect in initial phase
            13 => {
                evidence[magic + 20..magic + 28].fill(255);
                ""
            } // attempts cannot justify writes
            14 => {
                evidence[magic..magic + 16].fill(88);
                ""
            } // missing parent
            15 => {
                evidence.extend_from_slice(b"trailing");
                ""
            }
            _ => {
                evidence[magic + 28..magic + 32].copy_from_slice(&u32::MAX.to_be_bytes());
                ""
            }
        };
        if !sql.is_empty() {
            db.execute_batch(sql).unwrap();
        }
        db.execute(
            "UPDATE lifecycle_journals SET evidence=? WHERE operation_uuid=?",
            params![evidence, op(16).as_bytes().as_slice()],
        )
        .unwrap();
        // Rehash independently from persisted columns: a valid checksum must not
        // turn an impossible state, foreign parent or unsupported version into authority.
        let (epoch,security,attempt,phase,target):(i64,i64,i64,i64,Vec<u8>)=db.query_row("SELECT enrollment_epoch,security_generation,attempt_count,stage,target_identity FROM lifecycle_journals WHERE operation_uuid=?",[op(16).as_bytes().as_slice()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap();
        let mut h = Sha256::new();
        h.update(b"phi-profile-key-journal-v1\0");
        h.update(op(16).as_bytes());
        for n in [epoch, security, attempt, phase] {
            h.update(n.to_be_bytes());
        }
        h.update((target.len() as u64).to_be_bytes());
        h.update(target);
        h.update(evidence);
        db.execute(
            "UPDATE lifecycle_journals SET decision_digest=? WHERE operation_uuid=?",
            params![h.finalize().as_slice(), op(16).as_bytes().as_slice()],
        )
        .unwrap();
        drop(db);
        let before = f.scan();
        control.save_checkpoint(&before).unwrap();
        assert!(
            Store::open(&mut control, &f.path).is_err(),
            "accepted corrupt case {case}"
        );
        assert_eq!(f.scan().digest(), before.digest());
    }
}

#[test]
fn rolled_back_cancellation_remains_effective_for_new_reads_in_the_same_owner() {
    for failure in [Failure::Row, Failure::Sequence] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let bytes = remote(&ark, None);
        store
            .stage_key_operation(store.token(), op(17), &proof, &register(), &private)
            .unwrap();
        read(&mut store, 17, &proof, &private, ReadResult::Missing).unwrap();
        store.failure = Some(failure);
        assert!(store.cancel_key_operation(store.token(), op(17)).is_err());
        store.failure = None;
        assert!(!state(&store, 17).cancelled);
        assert!(
            store
                .issue_key_write(store.token(), op(17), &proof)
                .is_err()
        );
        // A fresh successful reconciliation may persist the cancellation latch,
        // but can never revive the user's cancelled operation in this owner.
        assert!(
            read(
                &mut store,
                17,
                &proof,
                &private,
                ReadResult::Envelope(&bytes)
            )
            .unwrap()
            .cancelled
        );
        assert!(
            store
                .open_key_payload(store.token(), op(17), &proof, &private)
                .is_err()
        );
    }
}

#[test]
fn aggregate_journal_budget_refuses_oversized_binding_without_persisting_unreadable_state() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, proof, _) = setup(&mut store);
    let intent = backfill(&store, "Default");
    store
        .db
        .execute(
            "UPDATE profiles SET guid=?",
            ["g".repeat(wire::MAX_MESSAGE_BYTES)],
        )
        .unwrap();
    let before = f.scan().digest();
    assert!(matches!(
        store.stage_key_operation(store.token(), op(18), &proof, &intent, &private),
        Err(Error::InvalidData)
    ));
    assert_eq!(f.scan().digest(), before);
    assert!(
        store
            .inspect_key_operation(store.token(), op(18))
            .unwrap()
            .is_none()
    );
}

#[test]
fn metadata_only_cas_may_land_after_retirement_without_reactivating_the_store() {
    for cancel in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let intent = backfill(&store, "Default");
        let original = remote(&ark, None);
        store
            .stage_key_operation(store.token(), op(5), &proof, &intent, &private)
            .unwrap();
        let mut late = None;
        let mut candidate = Vec::new();
        for _ in 0..3 {
            read(
                &mut store,
                5,
                &proof,
                &private,
                ReadResult::Envelope(&original),
            )
            .unwrap();
            let write = store.issue_key_write(store.token(), op(5), &proof).unwrap();
            assert_eq!(write.expected(), Some(original.as_slice()));
            if candidate.is_empty() {
                candidate = write.envelope().to_vec();
            }
            assert_eq!(write.envelope(), candidate);
            late = Some(write); // Lose callbacks; retain only the final stale handle.
        }
        read(
            &mut store,
            5,
            &proof,
            &private,
            ReadResult::Envelope(&original),
        )
        .unwrap();
        assert_eq!(state(&store, 5).phase, Phase::Contended);
        if cancel {
            store.cancel_key_operation(store.token(), op(5)).unwrap();
        }
        let cleanup = op(238);
        store
            .stage_sync_cleanup(
                store.token(),
                cleanup,
                proof.operation(),
                cleanup::Mode::Reconfigure,
            )
            .unwrap();
        super::cleanup_tests::quiesce(&mut store, cleanup);
        store
            .retire_local_sync_metadata(store.token(), cleanup)
            .unwrap();
        assert!(
            store
                .finish_key_write(late.unwrap(), WriteResult::Applied)
                .is_err()
        );
        let before = profiles::Payload::open(&original, &ark).unwrap();
        let after = profiles::Payload::open(&candidate, &ark).unwrap();
        assert_eq!(before.key().expose(), after.key().expose());
        assert_eq!(before.name(), after.name());
        assert_eq!(after.is_default(), Some(true));
        assert!(
            store
                .open_key_payload(store.token(), op(5), &proof, &private)
                .is_err()
        );
        assert!(retirement::read(&store.db, op(5)).unwrap().is_some());
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn rollback_key_reads_require_identical_completed_intent_and_never_allow_uncertain_writes() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, proof, ark) = setup(&mut store);
    let intent = backfill(&store, "Local");
    store.stage_key_operation(store.token(), op(70), &proof, &intent, &private).unwrap();
    let get = store.issue_key_read(store.token(), op(70), &proof).unwrap();
    store.finish_key_read(get, ReadResult::Unavailable, &private).unwrap();
    assert!(key_effects::require_rollback_settled(&store.db).is_err());
    // Merely having some Ready key read is insufficient: it must carry the
    // exact pending intent, not adoption in place of a default-flag choice.
    let adopted = Intent::Adopt { profile: ProfileUuid::new("remote".into()).unwrap(), local_is_default: false };
    store.stage_key_operation(store.token(), op(71), &proof, &adopted, &private).unwrap();
    let bytes = remote(&ark, Some(false));
    read(&mut store, 71, &proof, &private, ReadResult::Envelope(&bytes)).unwrap();
    assert!(key_effects::require_rollback_settled(&store.db).is_err());
    store.stage_key_operation(store.token(), op(72), &proof, &intent, &private).unwrap();
    read(&mut store, 72, &proof, &private, ReadResult::Envelope(&bytes)).unwrap();
    assert_eq!(key_effects::require_rollback_settled(&store.db).unwrap(), 1);
    store.db.execute("DELETE FROM profile_mappings WHERE local_id='Local'", []).unwrap();
    assert!(key_effects::require_rollback_settled(&store.db).is_err());
    store.db.execute("INSERT INTO profile_mappings VALUES('Local',?,1,0)", [b"remote".as_slice()]).unwrap();
    // An unissued creation is still unresolved work; an issued write is never
    // hidden by a different Ready operation or by complete entity cursors.
    store.stage_key_operation(store.token(), op(73), &proof, &register(), &private).unwrap();
    assert!(key_effects::require_rollback_settled(&store.db).is_err());
    read(&mut store, 73, &proof, &private, ReadResult::Missing).unwrap();
    let post = store.issue_key_write(store.token(), op(73), &proof).unwrap();
    assert!(key_effects::require_rollback_settled(&store.db).is_err());
    store.finish_key_write(post, WriteResult::Unavailable).unwrap();
    assert!(key_effects::require_rollback_settled(&store.db).is_err());
}
