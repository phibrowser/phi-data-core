use super::*;
use crate::data::sync::{
    journal,
    publish::{self, Preparation},
};
use phi_core::{ids::BatchId, wire::commits};

#[path = "data_sync_http_tests.rs"]
mod http_tests;
#[path = "data_sync_scope_settings_tests.rs"]
mod scope_settings_tests;

fn start(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> sync::Handle {
    let h = begin(store, private, proof);
    finish(store, &h, private, &page(b"publish-drained", false, &[])).unwrap();
    h
}
fn local(store: &mut Store<'_, '_>, operation: u8, boolean: bool) {
    let request = Request {
        operation: OperationId::from_bytes([operation; 16]),
        store: store.token.store,
        expected_revision: None,
        command: Command::EditSetting {
            key: Key::SelectionTint,
            value: Scalar::Bool(boolean),
        },
    };
    let token = store.token();
    assert!(matches!(
        store.execute_at(token, &request, date()).unwrap(),
        Outcome::Changed(_)
    ));
}
fn seed(store: &mut Store<'_, '_>) {
    let value = SettingValue {
        value: Some(Scalar::Bool(false)),
        ..Default::default()
    };
    store.commit_lifecycle(|db|{
        db.execute("INSERT INTO setting_values(key,value_kind,bool_value,stamp,stamped_signature,applicability,adoption_state,revision) VALUES('PhiSelectionTintEnabled',1,0,0,?,0,0,0)",[merge::value_signature(&value)])?;
        Ok(())
    }).unwrap();
    local(store, 151, true);
}
fn prepare(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
    operation: u8,
) -> publish::Prepared {
    match store
        .prepare_sync_settings(
            store.token(),
            h,
            OperationId::from_bytes([operation; 16]),
            private,
        )
        .unwrap()
    {
        Preparation::Ready(p) => p,
        other => panic!("not ready: {other:?}"),
    }
}
fn issue(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
    operation: u8,
) -> publish::Attempt {
    let p = prepare(store, h, private, operation);
    store.issue_sync_commit(store.token(), p, private).unwrap()
}
fn response(code: u64, id: &str, version: u64) -> Vec<u8> {
    [
        bytes(
            1,
            &[
                vec![11],
                int(2, code),
                bytes(3, id.as_bytes()),
                int(6, version),
                vec![12],
            ]
            .concat(),
        ),
        int(4, 0),
        bytes(6, b"birthday"),
    ]
    .concat()
}
fn complete(
    store: &mut Store<'_, '_>,
    attempt: publish::Attempt,
    code: u64,
    id: &str,
    version: u64,
) -> publish::Progress {
    store
        .finish_sync_commit(
            attempt,
            HttpResponse {
                headers: &[],
                received: ReceivedAt {
                    wall_ms: 0,
                    monotonic_ms: 0,
                },
                status: 200,
                body: &response(code, id, version),
            },
        )
        .unwrap()
}
fn journal(store: &Store<'_, '_>, operation: u8) -> journal::Journal {
    journal::read(&store.db, BatchId::from_bytes([operation; 16]))
        .unwrap()
        .unwrap()
}

#[test]
fn pending_pin_scope_survives_old_settings_ack_conflict_and_uncertain_request_replay() {
    use phi_core::pins::{Scope, scope::ChangeScope};
    for (code, restart) in [(1, false), (1, true), (2, false), (2, true)] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        seed(&mut store);
        let h = start(&mut store, &private, &proof);
        let attempt = issue(&mut store, &h, &private, 161);
        let original = journal(&store, 161).artifact.into_record();
        let scope = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        let choice = Request {
            operation: OperationId::from_bytes([171; 16]),
            store: store.token.store,
            expected_revision: None,
            command: Command::ChangePinScope(ChangeScope {
                source: scope.actual,
                target: Scope::App,
                generation: scope.generation,
                preferred_profile: None,
                preferred_space: None,
            }),
        };
        store.execute_at(store.token(), &choice, date()).unwrap();
        let pending = store.inspect_pin_scope(store.token()).unwrap();
        let scope_value = value(&store, "PhiPinnedTabScope");
        let attempt = if restart {
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
            let proof = fresh(&mut store, &private);
            let h = start(&mut store, &private, &proof);
            let attempt = issue(&mut store, &h, &private, 162);
            assert_eq!(journal(&store, 161).artifact.record(), &original);
            attempt
        } else {
            attempt
        };
        complete(&mut store, attempt, code, "scope-old-settings", 7);
        assert_eq!(pending, store.inspect_pin_scope(store.token()).unwrap());
        assert_eq!(scope_value, value(&store, "PhiPinnedTabScope"));
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(pending, store.inspect_pin_scope(store.token()).unwrap());
        assert_eq!(scope_value, value(&store, "PhiPinnedTabScope"));
        // New settings work is explicitly held, not reported equal/no-change.
        if code == 1 {
            let proof = fresh(&mut store, &private);
            let h = start(&mut store, &private, &proof);
            assert!(matches!(
                store
                    .prepare_sync_settings(
                        store.token(),
                        &h,
                        OperationId::from_bytes([163; 16]),
                        &private
                    )
                    .unwrap(),
                Preparation::Blocked(publish::Block::MetadataPending)
            ));
        }
    }
}

#[test]
fn replacing_unsent_settings_keeps_exact_evidence_and_current_intent_in_one_commit() {
    for failure in [
        None,
        Some(Failure::SyncPrepared(0)),
        Some(Failure::SyncPrepared(1)),
        Some(Failure::Row),
        Some(Failure::Sequence),
        Some(Failure::Commit),
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        seed(&mut store);
        let h = start(&mut store, &private, &proof);
        let old_handle = prepare(&mut store, &h, &private, 161);
        let old = journal(&store, 161).artifact.into_record();
        local(&mut store, 152, false);
        let before = f.scan();
        store.failure = failure;
        let result = store.prepare_sync_settings(
            store.token(),
            &h,
            OperationId::from_bytes([162; 16]),
            &private,
        );
        assert_eq!(result.is_err(), failure.is_some(), "{failure:?}");
        if failure.is_none() {
            assert_eq!(
                journal(&store, 161).status,
                journal::Status::WithdrawnUnsent
            );
            assert!(
                store
                    .issue_sync_commit(store.token(), old_handle, &private)
                    .is_err()
            );
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let retired = journal(&store, 161);
        assert_eq!(retired.artifact.record(), &old);
        if failure.is_some() && failure != Some(Failure::Commit) {
            assert_eq!(f.scan(), before);
            assert_eq!(retired.status, journal::Status::Prepared);
            assert!(
                journal::read(&store.db, BatchId::from_bytes([162; 16]))
                    .unwrap()
                    .is_none()
            );
        } else {
            assert_eq!(retired.status, journal::Status::WithdrawnUnsent);
            assert_eq!(journal(&store, 162).status, journal::Status::Prepared);
        }
        let proof = fresh(&mut store, &private);
        let h = start(&mut store, &private, &proof);
        let attempt = issue(&mut store, &h, &private, 162);
        let replacement = journal(&store, 162);
        assert_eq!(
            journal(&store, 161).status,
            journal::Status::WithdrawnUnsent
        );
        assert_ne!(
            replacement.artifact.record().entries[0].snapshot.projection,
            old.entries[0].snapshot.projection
        );
        assert_eq!(
            value(&store, "PhiSelectionTintEnabled").value,
            Some(Scalar::Bool(false))
        );
        complete(&mut store, attempt, 1, "server", 1);
        assert_eq!(
            value(&store, "PhiSelectionTintEnabled").value,
            Some(Scalar::Bool(false))
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn a_pulled_version_can_settle_a_versioned_request_but_never_an_uncertain_create() {
    for versioned in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        seed(&mut store);
        let h = begin(&mut store, &private, &proof);
        let entries = if versioned {
            vec![incoming(
                1,
                &payload([(
                    "PhiSelectionTintEnabled",
                    SettingValue {
                        value: Some(Scalar::Bool(false)),
                        updated_at_ms: 1,
                        unknown: vec![],
                    },
                )]),
            )]
        } else {
            vec![]
        };
        finish(&mut store, &h, &private, &page(b"first", false, &entries)).unwrap();
        let a = issue(&mut store, &h, &private, 161);
        let original = journal(&store, 161).artifact.record().clone();
        assert_eq!(
            original.entries[0].snapshot.base_server_version,
            i64::from(versioned)
        );
        store.fail_sync_commit(a).unwrap();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"newer",
                false,
                &[incoming(
                    2,
                    original.entries[0].snapshot.projection.as_ref().unwrap(),
                )],
            ),
        )
        .unwrap();
        let j = journal(&store, 161);
        assert_eq!(j.artifact.record(), &original);
        if versioned {
            assert_eq!(j.status, journal::Status::SupersededByPull);
            assert_eq!(j.entries, vec![0]);
            assert!(matches!(
                store
                    .prepare_sync_settings(
                        store.token(),
                        &h,
                        OperationId::from_bytes([162; 16]),
                        &private
                    )
                    .unwrap(),
                Preparation::NoChange
            ));
        } else {
            assert_eq!(j.status, journal::Status::OutcomeUnknown);
            let a = issue(&mut store, &h, &private, 162);
            assert_eq!(a.body(), original.exact_request);
            let id = format!("server-{}", merge::client_tag_hash("phi-settings"));
            complete(&mut store, a, 1, &id, 2);
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
fn full_settings_pull(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
    id: &str,
    version: u64,
    plain: &[u8],
) {
    let cipher =
        phi_core::keys::seal_symmetric(plain, &SymmetricKey::from_bytes(&[34; 32]).unwrap())
            .unwrap();
    let entry = [
        bytes(1, id.as_bytes()),
        int(4, version),
        bytes(21, &commits::specifics(&cipher).unwrap()),
        bytes(23, merge::client_tag_hash("phi-settings").as_bytes()),
    ]
    .concat();
    let a = store.issue_sync_pull(store.token(), h).unwrap();
    assert_eq!(
        a.body(),
        phi_core::wire::updates::request(b"", "birthday").unwrap()
    );
    store
        .finish_sync_pull(
            a,
            HttpResponse {
                headers: &[],
                received: ReceivedAt {
                    wall_ms: 2000,
                    monotonic_ms: 0,
                },
                status: 200,
                body: &page(b"replayed", false, &[entry]),
            },
            private,
        )
        .unwrap();
}

#[test]
fn invalid_settings_repair_reinterprets_the_exact_already_consumed_ciphertext() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    seed(&mut store);
    let plain = payload([(
        "PhiSelectionTintEnabled",
        SettingValue {
            value: Some(Scalar::Bool(false)),
            updated_at_ms: 1,
            ..Default::default()
        },
    )]);
    let original = incoming(1, &plain);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"before", false, std::slice::from_ref(&original)),
    )
    .unwrap();
    let a = issue(&mut store, &h, &private, 180);
    assert_eq!(
        complete(&mut store, a, 4, "", 0),
        publish::Progress::RetryLater
    );
    let h = begin(&mut store, &private, &proof);
    let a = store.issue_sync_pull(store.token(), &h).unwrap();
    assert_eq!(
        a.body(),
        phi_core::wire::updates::request(b"", "birthday").unwrap()
    );
    store
        .finish_sync_pull(
            a,
            HttpResponse {
                headers: &[],
                received: ReceivedAt {
                    wall_ms: 2000,
                    monotonic_ms: 0,
                },
                status: 200,
                body: &page(b"same-ciphertext", false, &[original]),
            },
            &private,
        )
        .unwrap();
    let (version, server, _) = cursor(&store);
    assert_eq!(version, 1);
    assert_eq!(server, plain);
    let _a = issue(&mut store, &h, &private, 181);
    assert_eq!(
        journal(&store, 180).artifact.record().entries[0]
            .snapshot
            .base_server_version,
        1
    );
    assert_eq!(journal(&store, 180).attempt, 2);
}

#[test]
fn a_lower_settings_replay_does_not_clear_the_conflict_association_as_absent() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    seed(&mut store);
    let plain = payload([(
        "PhiSelectionTintEnabled",
        SettingValue {
            value: Some(Scalar::Bool(false)),
            updated_at_ms: 1,
            ..Default::default()
        },
    )]);
    let original = incoming(1, &plain);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"first", false, std::slice::from_ref(&original)),
    )
    .unwrap();
    let a = issue(&mut store, &h, &private, 180);
    assert_eq!(
        complete(&mut store, a, 2, "conflict-id", 10),
        publish::Progress::PullRequired
    );
    finish(
        &mut store,
        &h,
        &private,
        &page(b"lower", false, &[original]),
    )
    .unwrap();
    let c: (Option<String>, i64, Option<Vec<u8>>) = store
        .db
        .query_row(
            "SELECT server_id,server_version,server_payload FROM entity_cursors WHERE kind=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(c, (Some("conflict-id".into()), 10, None));
    assert!(matches!(
        store
            .prepare_sync_settings(
                store.token(),
                &h,
                OperationId::from_bytes([181; 16]),
                &private
            )
            .unwrap(),
        Preparation::Blocked(publish::Block::HeldArrival)
    ));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn accepted_sent_snapshot_preserves_a_newer_edit_and_publishes_it_next_round() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    seed(&mut store);
    let h = start(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 161);
    let sent = journal(&store, 161).artifact.record().entries[0]
        .snapshot
        .projection
        .clone()
        .unwrap();
    let body = a.body().to_vec();
    assert_eq!(body, journal(&store, 161).artifact.request().body());
    local(&mut store, 152, false);
    let current = value(&store, "PhiSelectionTintEnabled");
    assert_eq!(
        complete(&mut store, a, 1, "server", 1),
        publish::Progress::Accepted
    );
    assert_eq!(value(&store, "PhiSelectionTintEnabled"), current);
    let (_, server, reconciled) = cursor(&store);
    assert_eq!(server, sent);
    assert_ne!(reconciled, sent);
    assert_eq!(journal(&store, 161).status, journal::Status::Processed);
    assert_eq!(journal(&store, 161).processed_attempt, Some(1));
    let h = start(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 162);
    let request = commits::Request::restore(a.body()).unwrap();
    assert_eq!(request.entries()[0].base_version, 1);
    assert_eq!(
        complete(&mut store, a, 1, "server", 2),
        publish::Progress::Accepted
    );
    let (pending,adoption):(Option<Vec<u8>>,i64)=store.db.query_row("SELECT pending_intent,adoption_state FROM setting_values WHERE key='PhiSelectionTintEnabled'",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
    assert!(pending.is_none());
    assert_eq!(adoption, 2);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn unknown_outcome_requires_a_new_drain_and_reuses_the_exact_request_after_local_edit_and_reopen() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    seed(&mut store);
    let h = start(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 161);
    let exact = a.body().to_vec();
    assert_eq!(
        store
            .finish_sync_commit(
                a,
                HttpResponse {
                    headers: &[],
                    received: ReceivedAt {
                        wall_ms: 0,
                        monotonic_ms: 0
                    },
                    status: 500,
                    body: &response(1, "server", 1)
                }
            )
            .unwrap(),
        publish::Progress::RetryLater
    );
    assert_eq!(journal(&store, 161).status, journal::Status::OutcomeUnknown);
    assert!(
        store
            .prepare_sync_settings(
                store.token(),
                &h,
                OperationId::from_bytes([162; 16]),
                &private
            )
            .is_err()
    );
    local(&mut store, 152, false);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .begin_sync_round(store.token(), domain(), &proof, &private, 0)
            .is_err()
    );
    let proof = fresh(&mut store, &private);
    let h = start(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 162);
    assert_eq!(a.body(), exact);
    assert_eq!(journal(&store, 161).attempt, 2);
    assert_eq!(
        complete(&mut store, a, 1, "server", 1),
        publish::Progress::Accepted
    );
    assert_eq!(
        value(&store, "PhiSelectionTintEnabled").value,
        Some(Scalar::Bool(false))
    );
    assert_ne!(cursor(&store).1, cursor(&store).2);
}

#[test]
fn dispatch_and_acknowledgement_failures_are_atomic_and_reopen_retains_uncertainty() {
    for (dispatch, failure) in [
        (true, Failure::SyncCommit(0)),
        (true, Failure::SyncCommit(1)),
        (true, Failure::Commit),
        (false, Failure::SyncSetting(0)),
        (false, Failure::SyncSetting(1)),
        (false, Failure::SyncCommit(0)),
        (false, Failure::SyncCommit(1)),
        (false, Failure::Row),
        (false, Failure::Sequence),
        (false, Failure::Commit),
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        seed(&mut store);
        let h = start(&mut store, &private, &proof);
        let p = prepare(&mut store, &h, &private, 161);
        let before = if dispatch {
            let before = f.scan();
            store.failure = Some(failure);
            let result = store.issue_sync_commit(store.token(), p, &private);
            assert!(result.is_err(), "dispatch {failure:?}");
            before
        } else {
            let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
            let before = f.scan();
            store.failure = Some(failure);
            assert!(
                store
                    .finish_sync_commit(
                        a,
                        HttpResponse {
                            headers: &[],
                            received: ReceivedAt {
                                wall_ms: 0,
                                monotonic_ms: 0
                            },
                            status: 200,
                            body: &response(1, "server", 1)
                        }
                    )
                    .is_err(),
                "ack {failure:?}"
            );
            before
        };
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let j = journal(&store, 161);
        if failure == Failure::Commit {
            assert!(f.scan().storage_commit_sequence() > before.storage_commit_sequence());
            assert_eq!(
                j.status,
                if dispatch {
                    journal::Status::OutcomeUnknown
                } else {
                    journal::Status::Processed
                }
            );
        } else {
            assert_eq!(f.scan(), before);
            assert_eq!(
                j.status,
                if dispatch {
                    journal::Status::Prepared
                } else {
                    journal::Status::OutcomeUnknown
                }
            );
        }
    }
}

#[test]
fn invalid_creates_block_after_three_processed_attempts_across_restart_and_edit_opens_a_new_generation()
 {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, mut proof) = paired(&mut store);
    seed(&mut store);
    let mut original = None;
    for n in 1..=3 {
        let h = start(&mut store, &private, &proof);
        let a = issue(&mut store, &h, &private, 160 + n as u8);
        if let Some(original) = &original {
            assert_eq!(a.body(), original);
        } else {
            original = Some(a.body().to_vec());
        }
        let result = complete(&mut store, a, 4, "", 0);
        assert_eq!(
            result,
            if n == 3 {
                publish::Progress::Blocked(publish::Block::RepairRequired)
            } else {
                publish::Progress::RetryLater
            }
        );
        let count: i64 = store
            .db
            .query_row("SELECT rejection_count FROM live_rejections", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(count, n);
        drop(store);
        store = Store::open(&mut control, &f.path).unwrap();
        proof = fresh(&mut store, &private);
    }
    let h = start(&mut store, &private, &proof);
    assert!(matches!(
        store
            .prepare_sync_settings(
                store.token(),
                &h,
                OperationId::from_bytes([170; 16]),
                &private
            )
            .unwrap(),
        Preparation::Blocked(publish::Block::RepairRequired)
    ));
    local(&mut store, 152, false);
    let p = prepare(&mut store, &h, &private, 171);
    let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
    assert_ne!(a.body(), original.unwrap());
    let (generation, count): (i64, i64) = store
        .db
        .query_row(
            "SELECT repair_generation,rejection_count FROM live_rejections",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((generation, count), (2, 0));
    assert_eq!(
        complete(&mut store, a, 1, "server", 1),
        publish::Progress::Accepted
    );
    assert!(
        !store
            .db
            .query_row("SELECT EXISTS(SELECT 1 FROM live_rejections)", [], |r| r
                .get::<_, bool>(
                0
            ))
            .unwrap()
    );
}

#[test]
fn conflict_requires_pull_and_only_one_scoped_retry_while_short_responses_never_acknowledge() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    seed(&mut store);
    let h = start(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 161);
    assert_eq!(
        complete(&mut store, a, 2, "conflict-id", 7),
        publish::Progress::PullRequired
    );
    // Calling prepare in the wrong phase retires that round. A fresh admission
    // still must drain; it cannot use this retained conflict as a received payload.
    assert!(
        store
            .prepare_sync_settings(
                store.token(),
                &h,
                OperationId::from_bytes([162; 16]),
                &private
            )
            .is_err()
    );
    assert!(
        !store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=1 AND server_payload IS NOT NULL)",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    let h = start(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 163);
    assert_eq!(
        complete(&mut store, a, 2, "conflict-id", 7),
        publish::Progress::PullRequired
    );
    finish(
        &mut store,
        &h,
        &private,
        &page(b"conflict-pull", false, &[]),
    )
    .unwrap();
    let a = issue(&mut store, &h, &private, 164);
    assert_eq!(
        complete(&mut store, a, 2, "conflict-id", 7),
        publish::Progress::RetryLater
    );
    let h = start(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 165);
    let short = [bytes(1, &[]), int(4, 0), bytes(6, b"birthday")].concat();
    assert_eq!(
        store
            .finish_sync_commit(
                a,
                HttpResponse {
                    headers: &[],
                    received: ReceivedAt {
                        wall_ms: 0,
                        monotonic_ms: 0
                    },
                    status: 200,
                    body: &short
                }
            )
            .unwrap(),
        publish::Progress::RetryLater
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM prepared_batches WHERE status=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert!(
        !store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=1 AND server_payload IS NOT NULL)",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
}

#[test]
fn stale_preparation_late_callback_security_retirement_and_oversize_cannot_bypass_admission() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    seed(&mut store);
    let h = start(&mut store, &private, &proof);
    let p = prepare(&mut store, &h, &private, 161);
    local(&mut store, 152, false);
    assert!(store.issue_sync_commit(store.token(), p, &private).is_err());
    let h = start(&mut store, &private, &proof);
    let late = issue(&mut store, &h, &private, 162);
    assert_eq!(
        journal(&store, 161).status,
        journal::Status::WithdrawnUnsent
    );
    store.end_sync_round(store.token(), &h, 0).unwrap();
    let current = start(&mut store, &private, &proof);
    let a = issue(&mut store, &current, &private, 163);
    assert!(
        store
            .finish_sync_commit(
                late,
                HttpResponse {
                    headers: &[],
                    received: ReceivedAt {
                        wall_ms: 0,
                        monotonic_ms: 0
                    },
                    status: 200,
                    body: &response(1, "late", 1)
                }
            )
            .is_err()
    );
    assert_eq!(
        store
            .finish_sync_commit(
                a,
                HttpResponse {
                    headers: &[],
                    received: ReceivedAt {
                        wall_ms: 0,
                        monotonic_ms: 0
                    },
                    status: 413,
                    body: b"encoded request too large"
                }
            )
            .unwrap(),
        publish::Progress::Blocked(publish::Block::Oversized)
    );
    let current = start(&mut store, &private, &proof);
    assert!(matches!(
        store
            .prepare_sync_settings(
                store.token(),
                &current,
                OperationId::from_bytes([164; 16]),
                &private
            )
            .unwrap(),
        Preparation::Blocked(publish::Block::Oversized)
    ));
    local(&mut store, 153, true);
    let p = prepare(&mut store, &current, &private, 165);
    store.retire_device_authorization().unwrap();
    assert!(store.issue_sync_commit(store.token(), p, &private).is_err());
}

#[test]
fn partial_conflict_evidence_survives_reopen_and_equal_version_pull_installs_the_actual_payload() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    seed(&mut store);
    let h = start(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 161);
    assert_eq!(
        complete(&mut store, a, 2, "conflict-id", 0),
        publish::Progress::PullRequired
    );
    let observed: (String, i64, Option<Vec<u8>>) = store
        .db
        .query_row(
            "SELECT server_id,server_version,server_payload FROM entity_cursors WHERE kind=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(observed, ("conflict-id".into(), 0, None));
    let state = store.sync_state(store.token()).unwrap().unwrap();
    assert_eq!(state.marker, None);
    assert!(state.cursor_loss);
    assert_eq!(state.replay_generation, 2);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let remote = payload([(
        "PhiSelectionTintEnabled",
        SettingValue {
            value: Some(Scalar::Bool(false)),
            updated_at_ms: 10,
            unknown: vec![],
        },
    )]);
    let h = begin(&mut store, &private, &proof);
    full_settings_pull(&mut store, &h, &private, "conflict-id", 7, &remote);
    assert_eq!(cursor(&store).1, remote);
    let a = issue(&mut store, &h, &private, 162);
    let request = commits::Request::restore(a.body()).unwrap();
    assert_eq!(
        request.entries()[0].server_id.as_deref(),
        Some("conflict-id")
    );
    assert_eq!(request.entries()[0].base_version, 7);
    assert_eq!(
        complete(&mut store, a, 2, "", 8),
        publish::Progress::PullRequired
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let future = SettingValue {
        value: None,
        updated_at_ms: 99,
        unknown: vec![0xa0, 6, 7],
    };
    let remote = payload([
        (
            "PhiSelectionTintEnabled",
            SettingValue {
                value: Some(Scalar::Bool(false)),
                updated_at_ms: 10,
                unknown: vec![],
            },
        ),
        ("remote-future", future.clone()),
    ]);
    let h = begin(&mut store, &private, &proof);
    full_settings_pull(&mut store, &h, &private, "conflict-id", 8, &remote);
    assert_eq!(cursor(&store).1, remote);
    assert_eq!(
        value(&store, "PhiSelectionTintEnabled").value,
        Some(Scalar::Bool(true))
    );
    let a = issue(&mut store, &h, &private, 163);
    assert_eq!(
        commits::Request::restore(a.body()).unwrap().entries()[0].base_version,
        8
    );
    let sent = journal(&store, 163).artifact.record().entries[0]
        .snapshot
        .projection
        .clone()
        .unwrap();
    let Some(EntityKind::Setting(sent)) = PhiEntity::decode(&sent).unwrap().kind else {
        panic!()
    };
    assert_eq!(sent.values["remote-future"], future);
    assert_eq!(
        complete(&mut store, a, 1, "conflict-id", 9),
        publish::Progress::Accepted
    );
}

#[test]
fn rediscovering_a_rejected_versioned_association_does_not_reset_the_repair_budget() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    seed(&mut store);
    let h = start(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 161);
    complete(&mut store, a, 1, "server", 1);
    let remote = cursor(&store).1;
    local(&mut store, 152, false);
    let h = start(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 162);
    assert_eq!(
        commits::Request::restore(a.body()).unwrap().entries()[0].base_version,
        1
    );
    complete(&mut store, a, 4, "", 0);
    let count: i64 = store
        .db
        .query_row("SELECT rejection_count FROM live_rejections", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(count, 0);
    let h = start(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 163);
    assert_eq!(
        commits::Request::restore(a.body()).unwrap().entries()[0].base_version,
        0
    );
    assert_eq!(
        complete(&mut store, a, 2, "server", 1),
        publish::Progress::PullRequired
    );
    full_settings_pull(&mut store, &h, &private, "server", 1, &remote);
    let a = issue(&mut store, &h, &private, 164);
    assert_eq!(
        commits::Request::restore(a.body()).unwrap().entries()[0].base_version,
        1
    );
    complete(&mut store, a, 4, "", 0);
    let count: i64 = store
        .db
        .query_row("SELECT rejection_count FROM live_rejections", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(count, 1);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn conflict_replay_latch_and_receipt_are_atomic_including_unknown_commit() {
    for failure in [
        Failure::SyncCommit(1),
        Failure::SyncReplay,
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        seed(&mut store);
        let h = start(&mut store, &private, &proof);
        let a = issue(&mut store, &h, &private, 161);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store
                .finish_sync_commit(
                    a,
                    HttpResponse {
                        headers: &[],
                        received: ReceivedAt {
                            wall_ms: 0,
                            monotonic_ms: 0
                        },
                        status: 200,
                        body: &response(2, "server", 8)
                    }
                )
                .is_err()
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let state = sync::read_state(&store.db).unwrap().unwrap();
        let committed = failure == Failure::Commit;
        assert_eq!(state.cursor_loss, committed);
        assert_eq!(state.full_replay_complete, !committed);
        assert_eq!(state.replay_generation, if committed { 2 } else { 1 });
        assert_eq!(
            journal(&store, 161).status,
            if committed {
                journal::Status::Processed
            } else {
                journal::Status::OutcomeUnknown
            }
        );
        if !committed {
            assert_eq!(f.scan(), before);
        }
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        let a = store.issue_sync_pull(store.token(), &h).unwrap();
        assert_eq!(
            a.body(),
            phi_core::wire::updates::request(
                if committed { b"" } else { b"publish-drained" },
                "birthday"
            )
            .unwrap()
        );
    }
}

#[test]
fn complete_replay_absence_and_marker_cannot_commit_separately() {
    for failure in [
        Failure::SyncPage(0),
        Failure::SyncPage(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        seed(&mut store);
        let h = start(&mut store, &private, &proof);
        let a = issue(&mut store, &h, &private, 161);
        assert_eq!(
            complete(&mut store, a, 2, "server", 8),
            publish::Progress::PullRequired
        );
        let before = f.scan();
        store.failure = Some(failure);
        assert!(finish(&mut store, &h, &private, &page(b"full-empty", false, &[])).is_err());
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let committed = failure == Failure::Commit;
        let state = sync::read_state(&store.db).unwrap().unwrap();
        assert_eq!(state.cursor_loss, !committed);
        assert_eq!(state.full_replay_complete, committed);
        let id: Option<String> = store
            .db
            .query_row(
                "SELECT server_id FROM entity_cursors WHERE kind=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            id,
            if committed {
                None
            } else {
                Some("server".into())
            }
        );
        if !committed {
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn remote_convergence_clears_rejection_without_inventing_an_ack() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    seed(&mut store);
    let h = start(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 161);
    let plain = journal(&store, 161).artifact.record().entries[0]
        .snapshot
        .projection
        .clone()
        .unwrap();
    complete(&mut store, a, 4, "", 0);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"echo", false, &[incoming(2, &plain)]),
    )
    .unwrap();
    assert!(matches!(
        store
            .prepare_sync_settings(
                store.token(),
                &h,
                OperationId::from_bytes([162; 16]),
                &private
            )
            .unwrap(),
        Preparation::NoChange
    ));
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM live_rejections", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(journal(&store, 161).entries, vec![4]);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

fn tombstone(version: u64) -> Vec<u8> {
    entity(&merge::client_tag_hash("phi-settings"), version, true, b"")
}
fn heal_rounds(store: &Store<'_, '_>) -> i64 {
    sync::read_state(&store.db)
        .unwrap()
        .unwrap()
        .settings_heal_rounds
}

#[test]
fn tombstone_healing_keeps_values_and_requires_real_intent_then_ignores_an_older_deletion() {
    for edit_while_deleted in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        seed(&mut store);
        let h = start(&mut store, &private, &proof);
        let a = issue(&mut store, &h, &private, 161);
        complete(&mut store, a, 1, "server", 1);
        for round in 1..=3 {
            let h = begin(&mut store, &private, &proof);
            let entries = if round == 1 {
                vec![tombstone(2)]
            } else {
                vec![]
            };
            finish(&mut store, &h, &private, &page(b"deleted", false, &entries)).unwrap();
            assert_eq!(heal_rounds(&store), if round == 3 { 0 } else { round });
            if round == 1 && edit_while_deleted {
                local(&mut store, 152, false);
            }
            if round < 3 {
                assert!(matches!(
                    store
                        .prepare_sync_settings(
                            store.token(),
                            &h,
                            OperationId::from_bytes([162; 16]),
                            &private
                        )
                        .unwrap(),
                    Preparation::Blocked(publish::Block::HeldArrival)
                ));
            } else if !edit_while_deleted {
                assert!(matches!(
                    store
                        .prepare_sync_settings(
                            store.token(),
                            &h,
                            OperationId::from_bytes([162; 16]),
                            &private
                        )
                        .unwrap(),
                    Preparation::NoChange
                ));
            }
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        assert_eq!(
            value(&store, "PhiSelectionTintEnabled").value,
            Some(Scalar::Bool(!edit_while_deleted))
        );
        if !edit_while_deleted {
            local(&mut store, 152, false);
        }
        let h = start(&mut store, &private, &proof);
        let a = issue(&mut store, &h, &private, 162);
        let request = commits::Request::restore(a.body()).unwrap();
        assert_eq!(request.entries()[0].base_version, 0);
        assert_eq!(request.entries()[0].server_id, None);
        complete(&mut store, a, 1, "server", 3);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"old-delete", false, &[tombstone(2)]),
        )
        .unwrap();
        assert_eq!(heal_rounds(&store), 0);
        assert_eq!(cursor(&store).0, 3);
        assert!(matches!(
            store
                .prepare_sync_settings(
                    store.token(),
                    &h,
                    OperationId::from_bytes([163; 16]),
                    &private
                )
                .unwrap(),
            Preparation::NoChange
        ));
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn healing_counts_complete_rounds_and_an_intervening_unreadable_record_breaks_the_streak() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"partial", true, &[tombstone(1)]),
    )
    .unwrap();
    assert_eq!(heal_rounds(&store), 0);
    finish(&mut store, &h, &private, &page(b"complete", false, &[])).unwrap();
    assert_eq!(heal_rounds(&store), 1);
    let h = begin(&mut store, &private, &proof);
    for i in 0..phi_core::sync::round::PAGE_BUDGET {
        finish(&mut store, &h, &private, &page(&[i as u8], true, &[])).unwrap();
    }
    assert_eq!(heal_rounds(&store), 1);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"unreadable",
            false,
            &[entity(
                &merge::client_tag_hash("phi-settings"),
                2,
                false,
                b"bad",
            )],
        ),
    )
    .unwrap();
    assert_eq!(heal_rounds(&store), 0);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"deleted-again", false, &[tombstone(3)]),
    )
    .unwrap();
    assert_eq!(heal_rounds(&store), 1);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

/// Finding 2 of the review of Mac `3d5863f2` (recorded difference, not
/// built): with an explicit local edit, the round that arms the healing of a
/// settings tombstone already sends the create, where the Mac waits one round.
/// When another device created the account's settings record meanwhile, the
/// service refuses that create as a conflict; the pull then lands the
/// account's record and the values follow their stamps as for any two
/// edits: the user's later edit is published over the account's record, and a
/// later edit of the account is kept. Nothing is lost either way.
#[test]
fn an_early_heal_create_meets_the_accounts_new_record_and_values_follow_their_stamps() {
    for account_later in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        seed(&mut store);
        let h = start(&mut store, &private, &proof);
        let a = issue(&mut store, &h, &private, 161);
        complete(&mut store, a, 1, "server", 1);
        let mut h = start(&mut store, &private, &proof);
        for round in 1..=3 {
            h = begin(&mut store, &private, &proof);
            let entries = if round == 1 {
                vec![tombstone(2)]
            } else {
                vec![]
            };
            finish(&mut store, &h, &private, &page(b"deleted", false, &entries)).unwrap();
            if round == 1 {
                local(&mut store, 152, false);
            }
        }
        let edited = value(&store, "PhiSelectionTintEnabled");
        assert_eq!(edited.value, Some(Scalar::Bool(false)));
        // The arming round sends the create of the user's edit.
        let a = issue(&mut store, &h, &private, 162);
        let request = commits::Request::restore(a.body()).unwrap();
        assert_eq!(request.entries()[0].base_version, 0);
        // The record another device created, as the service names it.
        let id = format!("server-{}", merge::client_tag_hash("phi-settings"));
        assert_eq!(
            complete(&mut store, a, 2, &id, 5),
            publish::Progress::PullRequired
        );
        // The account's record of another device arrives.
        let stamp = edited.updated_at_ms + if account_later { 1000 } else { -1000 };
        let theirs = payload([(
            "PhiSelectionTintEnabled",
            SettingValue {
                value: Some(Scalar::Bool(true)),
                updated_at_ms: stamp,
                ..Default::default()
            },
        )]);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"account-record", false, &[incoming(5, &theirs)]),
        )
        .unwrap();
        let kept = value(&store, "PhiSelectionTintEnabled");
        assert_eq!(
            kept.value,
            Some(Scalar::Bool(account_later)),
            "{account_later}"
        );
        let h = begin(&mut store, &private, &proof);
        finish(&mut store, &h, &private, &page(b"after", false, &[])).unwrap();
        // The next publication carries the value that won, over the
        // account's record (the store's own registers that the record lacks
        // go with it).
        let a = issue(&mut store, &h, &private, 163);
        let request = commits::Request::restore(a.body()).unwrap();
        assert_eq!(request.entries()[0].base_version, 5);
        assert_eq!(request.entries()[0].server_id.as_deref(), Some(id.as_str()));
        let sent = journal(&store, 163).artifact.record().entries[0]
            .snapshot
            .projection
            .clone()
            .unwrap();
        let Some(EntityKind::Setting(sent)) = PhiEntity::decode(&sent).unwrap().kind else {
            panic!()
        };
        assert_eq!(
            sent.values["PhiSelectionTintEnabled"], kept,
            "{account_later}"
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

/// C2 of the review of Mac `3d5863f2` (Mac `66be9950`): while the account's
/// settings entity is recorded as unreadable, the settings publication waits
/// and the shared marker is never rewound for it: every round's pull keeps
/// its marker and no replay is armed, so the other kinds go on syncing.
#[test]
fn an_unreadable_settings_record_holds_publication_and_never_rewinds_the_marker() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    seed(&mut store);
    let h = start(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 161);
    complete(&mut store, a, 1, "server", 1);
    local(&mut store, 152, false);
    let unreadable = entity(&merge::client_tag_hash("phi-settings"), 2, false, b"bad");
    for (round, marker) in [b"unreadable".as_slice(), b"later", b"later-still"]
        .into_iter()
        .enumerate()
    {
        let h = begin(&mut store, &private, &proof);
        let entries = if round == 0 {
            vec![unreadable.clone()]
        } else {
            vec![]
        };
        finish(&mut store, &h, &private, &page(marker, false, &entries)).unwrap();
        assert!(matches!(
            store
                .prepare_sync_settings(
                    store.token(),
                    &h,
                    OperationId::from_bytes([162; 16]),
                    &private
                )
                .unwrap(),
            Preparation::Blocked(publish::Block::HeldArrival)
        ));
        let state = sync::read_state(&store.db).unwrap().unwrap();
        assert_eq!(state.marker.as_deref(), Some(marker), "{round}");
        assert!(!state.replay_in_progress, "{round}");
    }
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn healed_deletion_cursor_and_marker_commit_atomically_and_never_erase_values() {
    for failure in [
        Failure::SyncPage(0),
        Failure::SyncPage(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        seed(&mut store);
        let h = start(&mut store, &private, &proof);
        let a = issue(&mut store, &h, &private, 161);
        complete(&mut store, a, 1, "server", 1);
        for entries in [vec![tombstone(2)], vec![]] {
            let h = begin(&mut store, &private, &proof);
            finish(
                &mut store,
                &h,
                &private,
                &page(b"before-heal", false, &entries),
            )
            .unwrap();
        }
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(finish(&mut store, &h, &private, &page(b"healed", false, &[])).is_err());
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            heal_rounds(&store),
            if failure == Failure::Commit { 0 } else { 2 }
        );
        assert_eq!(
            value(&store, "PhiSelectionTintEnabled").value,
            Some(Scalar::Bool(true))
        );
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn held_settings_allow_only_exact_unknown_request_settlement_and_keep_fresh_publication_blocked() {
    for dispatched in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        seed(&mut store);
        let h = start(&mut store, &private, &proof);
        let p = prepare(&mut store, &h, &private, 161);
        if dispatched {
            let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
            store.fail_sync_commit(a).unwrap();
        }
        let exact = journal(&store, 161).artifact.request().body().to_vec();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"held",
                false,
                &[entity(
                    &merge::client_tag_hash("phi-settings"),
                    5,
                    false,
                    b"unreadable",
                )],
            ),
        )
        .unwrap();
        if dispatched {
            let a = issue(&mut store, &h, &private, 162);
            assert_eq!(a.body(), exact);
            complete(&mut store, a, 1, "settings-id", 1);
            assert_eq!(journal(&store, 161).status, journal::Status::Processed);
        } else {
            assert!(matches!(
                store
                    .prepare_sync_settings(
                        store.token(),
                        &h,
                        OperationId::from_bytes([162; 16]),
                        &private
                    )
                    .unwrap(),
                Preparation::Blocked(publish::Block::HeldArrival)
            ));
            assert_eq!(journal(&store, 161).status, journal::Status::Prepared);
        }
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM prepared_batches", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            1
        );
        let h = start(&mut store, &private, &proof);
        assert!(matches!(
            store
                .prepare_sync_settings(
                    store.token(),
                    &h,
                    OperationId::from_bytes([163; 16]),
                    &private
                )
                .unwrap(),
            Preparation::Blocked(publish::Block::HeldArrival)
        ));
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}
