use super::*;
use crate::data::approval::{
    self, CreateResult, ListResult, Phase, PollResult, RequestStatus, WithdrawalResult,
};
use phi_core::keys::{DevicePrivateKey, SymmetricKey, approval::PendingRequest, seal_device};

fn op() -> OperationId {
    OperationId::from_bytes([201; 16])
}
fn next_op() -> OperationId {
    OperationId::from_bytes([202; 16])
}
fn private() -> DevicePrivateKey {
    DevicePrivateKey::from_bytes(&[17; 32]).unwrap()
}
fn stage(store: &mut Store<'_, '_>) -> approval::Approval {
    store
        .stage_legacy_approval(
            store.token(),
            op(),
            &private().public_key().unwrap(),
            "Synthetic\0设备",
            "mac",
        )
        .unwrap()
}
fn state(store: &Store<'_, '_>) -> approval::Approval {
    store
        .inspect_approval(store.token(), op())
        .unwrap()
        .unwrap()
}
fn listed(store: &mut Store<'_, '_>, rows: &[PendingRequest]) {
    let get = store.issue_approval_list(store.token(), op()).unwrap();
    store
        .finish_approval_list(get, ListResult::Pending(rows))
        .unwrap();
}
fn pending(id: &str) -> PendingRequest {
    PendingRequest {
        request_id: id.into(),
        public_key: private().public_key().unwrap().as_bytes().to_vec(),
    }
}
fn post(store: &mut Store<'_, '_>) -> approval::CreateAttempt {
    listed(store, &[]);
    store.issue_approval_create(store.token(), op()).unwrap()
}

#[test]
fn native_preflight_reference_matches_exact_key_cleanup_and_failure_gates() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../compatibility/approval.json")).unwrap();
    for (case, unrelated_size) in fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|case| [(case, 3), (case, 32)])
    {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        stage(&mut store);
        let mut rows = vec![PendingRequest {
            request_id: "unrelated".into(),
            public_key: vec![18; unrelated_size],
        }];
        for n in 0..case["matching"].as_u64().unwrap() {
            rows.push(pending(&format!("own-{n}")));
        }
        listed(&mut store, &rows);
        let mut calls = vec!["list".to_string()];
        while state(&store).phase == Phase::Withdrawing {
            let deny = store
                .issue_approval_withdrawal(store.token(), op())
                .unwrap();
            calls.push(format!("deny:{}", deny.request_id()));
            let result = match case["refusal"].as_str().unwrap() {
                "none" => WithdrawalResult::Withdrawn,
                "not_pending" => WithdrawalResult::NotPending,
                "not_found" => WithdrawalResult::NotFound,
                _ => WithdrawalResult::Unavailable,
            };
            store.finish_approval_withdrawal(deny, result).unwrap();
            if result == WithdrawalResult::Unavailable {
                break;
            }
        }
        // Target safety requires fresh preflight after cleanup; native call
        // traces above establish cleanup decisions, not reuse of old evidence.
        if state(&store).phase == Phase::Preflight {
            listed(&mut store, &[]);
        }
        let created = store.issue_approval_create(store.token(), op()).is_ok();
        if created {
            calls.push("create".into());
        }
        assert_eq!(created, case["created"].as_bool().unwrap());
        assert_eq!(serde_json::to_value(calls).unwrap(), case["calls"]);
    }
}

#[test]
fn late_create_after_cancel_and_later_lookup_is_retained_then_withdrawn() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    stage(&mut store);
    let create = post(&mut store);
    assert_eq!(create.name(), "Synthetic\0设备");
    assert_eq!(create.platform(), "mac");
    store.cancel_approval(store.token(), op()).unwrap();
    listed(&mut store, &[]);
    assert_eq!(state(&store).phase, Phase::CreationUncertain);
    assert!(
        store
            .stage_legacy_approval(store.token(), next_op(), create.device(), "n", "mac")
            .is_err()
    );
    store
        .finish_approval_create(create, CreateResult::Created("exact-server-id"))
        .unwrap();
    assert_eq!(state(&store).request_id.as_deref(), Some("exact-server-id"));
    assert_eq!(state(&store).phase, Phase::Withdrawing);
    let deny = store
        .issue_approval_withdrawal(store.token(), op())
        .unwrap();
    assert_eq!(deny.request_id(), "exact-server-id");
    store
        .finish_approval_withdrawal(deny, WithdrawalResult::NotPending)
        .unwrap();
    assert_eq!(state(&store).phase, Phase::Cancelled);
    let next = store
        .stage_legacy_approval(
            store.token(),
            next_op(),
            &private().public_key().unwrap(),
            "n",
            "mac",
        )
        .unwrap();
    assert_eq!(next.enrollment_epoch, 2);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(state(&store).phase, Phase::Cancelled);
}

#[test]
fn unknown_creation_survives_restart_and_empty_pending_list_never_allows_replacement() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../compatibility/approval-service.json")).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    for label in [
        "empty_list_with_unobserved_approval",
        "empty_list_without_any_request",
    ] {
        assert!(
            cases.iter().find(|v| v["case"] == label).unwrap()["ids"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        stage(&mut store);
        let old = post(&mut store);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store.finish_approval_create(old, CreateResult::Created("old")),
            Err(Error::StaleSession)
        ));
        listed(&mut store, &[]);
        assert_eq!(state(&store).phase, Phase::CreationUncertain);
        assert!(store.issue_approval_create(store.token(), op()).is_err());
        listed(&mut store, &[pending("one"), pending("two")]);
        assert_eq!(state(&store).phase, Phase::Ambiguous);
        assert_eq!(state(&store).request_id, None);
        // A candidate disappearing may have been approved. Shrinking the list
        // must never identify the remaining candidate as the original request.
        listed(&mut store, &[pending("one")]);
        assert_eq!(state(&store).phase, Phase::Ambiguous);
        assert_eq!(state(&store).request_id, None);
        store.cancel_approval(store.token(), op()).unwrap();
        for id in ["one", "two"] {
            let deny = store
                .issue_approval_withdrawal(store.token(), op())
                .unwrap();
            assert_eq!(deny.request_id(), id);
            store
                .finish_approval_withdrawal(deny, WithdrawalResult::Withdrawn)
                .unwrap();
        }
        assert_eq!(state(&store).phase, Phase::CreationUncertain);
        listed(&mut store, &[pending("one")]);
        assert_eq!(state(&store).phase, Phase::CreationUncertain);
        assert_eq!(state(&store).request_id, None);
        assert!(
            store
                .stage_legacy_approval(
                    store.token(),
                    next_op(),
                    &private().public_key().unwrap(),
                    "n",
                    "mac"
                )
                .is_err()
        );
    }
}

#[test]
fn approved_grant_requires_fresh_poll_correct_key_and_uncancelled_owner() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    stage(&mut store);
    let create = post(&mut store);
    store
        .finish_approval_create(create, CreateResult::Created("request"))
        .unwrap();
    let key = SymmetricKey::from_bytes(&[87; 32]).unwrap();
    let envelope = seal_device(key.expose(), &private().public_key().unwrap()).unwrap();
    let poll = store.issue_approval_poll(store.token(), op()).unwrap();
    store
        .finish_approval_poll(
            poll,
            PollResult::Request {
                request: &pending("request"),
                status: RequestStatus::Approved(&envelope),
            },
        )
        .unwrap();
    assert_eq!(
        store
            .open_approval_grant(store.token(), op(), &private())
            .unwrap()
            .expose(),
        key.expose()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .open_approval_grant(store.token(), op(), &private())
            .is_err()
    );
    let poll = store.issue_approval_poll(store.token(), op()).unwrap();
    store
        .finish_approval_poll(
            poll,
            PollResult::Request {
                request: &pending("request"),
                status: RequestStatus::Approved(&envelope),
            },
        )
        .unwrap();
    assert!(
        store
            .open_approval_grant(
                store.token(),
                op(),
                &DevicePrivateKey::from_bytes(&[19; 32]).unwrap()
            )
            .is_err()
    );
    store.failure = Some(Failure::Row);
    assert!(store.cancel_approval(store.token(), op()).is_err());
    store.failure = None;
    assert!(
        store
            .open_approval_grant(store.token(), op(), &private())
            .is_err()
    );
    store.cancel_approval(store.token(), op()).unwrap();
    assert_eq!(state(&store).phase, Phase::Cancelled);
    assert_eq!(store.control.state().unwrap().high_water, 50);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM sync_state", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn cancelled_preflight_cannot_dispatch_and_a_remount_requires_fresh_preflight() {
    for cancel in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        stage(&mut store);
        let old = store.issue_approval_list(store.token(), op()).unwrap();
        if cancel {
            store.cancel_approval(store.token(), op()).unwrap();
            assert!(
                store
                    .finish_approval_list(old, ListResult::Pending(&[]))
                    .is_err()
            );
        } else {
            store
                .finish_approval_list(old, ListResult::Pending(&[]))
                .unwrap();
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(store.issue_approval_create(store.token(), op()).is_err());
        if !cancel {
            listed(&mut store, &[]);
            store.issue_approval_create(store.token(), op()).unwrap();
        }
    }
}

#[test]
fn all_request_boundaries_rollback_or_reopen_committed_evidence_without_authority() {
    for step in 0..12 {
        for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            if step > 0 {
                stage(&mut store);
            }
            let list = if step == 2 {
                Some(store.issue_approval_list(store.token(), op()).unwrap())
            } else {
                None
            };
            if step == 3 {
                listed(&mut store, &[]);
            }
            let create = if matches!(step, 4 | 10) {
                Some(post(&mut store))
            } else {
                None
            };
            if matches!(step, 5 | 6) {
                listed(&mut store, &[pending("old")]);
            }
            let withdraw = if step == 6 {
                Some(
                    store
                        .issue_approval_withdrawal(store.token(), op())
                        .unwrap(),
                )
            } else {
                None
            };
            if matches!(step, 7..=9 | 11) {
                let create = post(&mut store);
                store
                    .finish_approval_create(create, CreateResult::Created("request"))
                    .unwrap();
            }
            let poll = if matches!(step, 8 | 11) {
                Some(store.issue_approval_poll(store.token(), op()).unwrap())
            } else {
                None
            };
            let cipher = seal_device(&[53; 32], &private().public_key().unwrap()).unwrap();
            let before = f.scan().digest();
            store.failure = Some(failure);
            let result = match step {
                0 => store
                    .stage_legacy_approval(
                        store.token(),
                        op(),
                        &private().public_key().unwrap(),
                        "Synthetic\0设备",
                        "mac",
                    )
                    .map(|_| ()),
                1 => store.issue_approval_list(store.token(), op()).map(|_| ()),
                2 => store
                    .finish_approval_list(list.unwrap(), ListResult::Pending(&[]))
                    .map(|_| ()),
                3 => store.issue_approval_create(store.token(), op()).map(|_| ()),
                4 => store
                    .finish_approval_create(create.unwrap(), CreateResult::Created("request"))
                    .map(|_| ()),
                5 => store
                    .issue_approval_withdrawal(store.token(), op())
                    .map(|_| ()),
                6 => store
                    .finish_approval_withdrawal(withdraw.unwrap(), WithdrawalResult::Withdrawn)
                    .map(|_| ()),
                7 => store.issue_approval_poll(store.token(), op()).map(|_| ()),
                8 => store
                    .finish_approval_poll(
                        poll.unwrap(),
                        PollResult::Request {
                            request: &pending("request"),
                            status: RequestStatus::Approved(&cipher),
                        },
                    )
                    .map(|_| ()),
                9 => store.cancel_approval(store.token(), op()).map(|_| ()),
                10 => store
                    .finish_approval_create(create.unwrap(), CreateResult::Rejected)
                    .map(|_| ()),
                _ => store
                    .finish_approval_poll(
                        poll.unwrap(),
                        PollResult::Request {
                            request: &pending("request"),
                            status: RequestStatus::Denied,
                        },
                    )
                    .map(|_| ()),
            };
            assert!(result.is_err(), "step {step}, failure {failure:?}");
            if failure != Failure::Commit {
                assert_eq!(f.scan().digest(), before, "step {step}");
            }
            assert!(
                store
                    .open_approval_grant(store.token(), op(), &private())
                    .is_err()
            );
            drop(store);
            let store = Store::open(&mut control, &f.path).unwrap();
            let recovered = store.inspect_approval(store.token(), op()).unwrap();
            assert_eq!(recovered.is_some(), step != 0 || failure == Failure::Commit);
            if let Some(value) = recovered {
                if step == 4 {
                    assert_eq!(value.request_id.is_some(), failure == Failure::Commit);
                }
                if step == 8 {
                    assert_eq!(value.phase == Phase::Granted, failure == Failure::Commit);
                }
                if step == 9 {
                    assert_eq!(value.cancelled, failure == Failure::Commit);
                }
            }
            assert!(
                store
                    .open_approval_grant(store.token(), op(), &private())
                    .is_err()
            );
        }
    }
}

#[test]
fn late_original_result_preserves_every_ambiguous_cleanup_id() {
    for cancelled in [false, true] {
        for rejected in [false, true] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            stage(&mut store);
            let create = post(&mut store);
            listed(&mut store, &[pending("one"), pending("two")]);
            if cancelled {
                store.cancel_approval(store.token(), op()).unwrap();
            }
            store
                .finish_approval_create(
                    create,
                    if rejected {
                        CreateResult::Rejected
                    } else {
                        CreateResult::Created("one")
                    },
                )
                .unwrap();
            let expected = if cancelled || rejected {
                vec!["one", "two"]
            } else {
                vec!["two"]
            };
            for id in expected {
                let deny = store
                    .issue_approval_withdrawal(store.token(), op())
                    .unwrap();
                assert_eq!(deny.request_id(), id);
                store
                    .finish_approval_withdrawal(deny, WithdrawalResult::NotPending)
                    .unwrap();
                if cancelled {
                    store.cancel_approval(store.token(), op()).unwrap();
                }
            }
            assert_eq!(
                state(&store).phase,
                if cancelled {
                    Phase::Cancelled
                } else if rejected {
                    Phase::Refused
                } else {
                    Phase::Waiting
                }
            );
            drop(store);
            Store::open(&mut control, &f.path).unwrap();
        }
    }
}

#[test]
fn invalid_status_identity_ciphertext_and_failed_new_dispatch_never_release_a_key() {
    for bad in 0..6 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        stage(&mut store);
        let create = post(&mut store);
        store
            .finish_approval_create(create, CreateResult::Created("request"))
            .unwrap();
        let poll = store.issue_approval_poll(store.token(), op()).unwrap();
        let mut request = pending("request");
        if bad == 0 {
            request.request_id = "wrong".into();
        }
        if bad == 1 {
            request.public_key = vec![29; 32];
        }
        let cipher = if bad == 2 {
            vec![2, 0, 1]
        } else {
            seal_device(
                &vec![53; if bad == 3 { 31 } else { 32 }],
                &private().public_key().unwrap(),
            )
            .unwrap()
        };
        if bad == 4 {
            store.failure = Some(Failure::Row);
            assert!(store.issue_approval_poll(store.token(), op()).is_err());
            store.failure = None;
        }
        if bad == 5 {
            store.failure = Some(Failure::Sequence);
            assert!(store.cancel_approval(store.token(), op()).is_err());
            store.failure = None;
        }
        let result = store.finish_approval_poll(
            poll,
            PollResult::Request {
                request: &request,
                status: RequestStatus::Approved(&cipher),
            },
        );
        assert_eq!(result.is_ok(), matches!(bad, 2 | 3));
        assert!(
            store
                .open_approval_grant(store.token(), op(), &private())
                .is_err()
        );
    }
}

#[test]
fn account_fences_receipt_namespace_and_corrupt_journals_are_not_bypassed() {
    for sql in [
        "UPDATE lifecycle_journals SET format_version=2 WHERE kind=3",
        "UPDATE lifecycle_journals SET stage=7,outcome=1 WHERE kind=3",
        "UPDATE lifecycle_journals SET request_id='unbound' WHERE kind=3",
        "UPDATE lifecycle_journals SET expected_revision=1 WHERE kind=3",
        "UPDATE lifecycle_journals SET secret_reference='forbidden' WHERE kind=3",
        "UPDATE lifecycle_journals SET enrollment_epoch=999 WHERE kind=3",
        "UPDATE lifecycle_journals SET security_generation=999 WHERE kind=3",
        "UPDATE lifecycle_journals SET evidence=x'00' WHERE kind=3",
        "UPDATE lifecycle_journals SET kind=999 WHERE kind=3",
    ] {
        let f = Fixture::new();
        let other = Fixture::new_named("other");
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let original = stage(&mut store);
        assert_eq!(stage(&mut store), original);
        assert!(matches!(
            store.stage_legacy_approval(
                store.token(),
                op(),
                &private().public_key().unwrap(),
                "changed",
                "mac"
            ),
            Err(Error::OperationIdConflict)
        ));
        let create = post(&mut store);
        let mut other_lock = locking::AccountLock::acquire(&other.dir).unwrap();
        let mut other_control = ControlStore::open(&mut other_lock, &other.identity).unwrap();
        let mut other_store = Store::open(&mut other_control, &other.path).unwrap();
        assert!(matches!(
            other_store.finish_approval_create(create, CreateResult::Created("request")),
            Err(Error::StaleSession)
        ));
        assert!(matches!(
            store.execute_at(store.token(), &request(201, "collision"), date()),
            Err(Error::OperationIdConflict)
        ));
        store
            .execute_at(store.token(), &request(203, "ordinary edit"), date())
            .unwrap();
        assert!(matches!(
            store.stage_legacy_approval(
                store.token(),
                OperationId::from_bytes([203; 16]),
                &private().public_key().unwrap(),
                "n",
                "mac"
            ),
            Err(Error::OperationIdConflict)
        ));
        drop(store);
        f.connection().execute_batch(sql).unwrap();
        let before = f.scan().digest();
        assert!(Store::open(&mut control, &f.path).is_err());
        assert_eq!(f.scan().digest(), before);
    }
}

#[test]
fn actual_sqlite_abort_fences_the_owner_and_no_approval_key_is_returned() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    stage(&mut store);
    let create = post(&mut store);
    store
        .finish_approval_create(create, CreateResult::Created("request"))
        .unwrap();
    let poll = store.issue_approval_poll(store.token(), op()).unwrap();
    let cipher = seal_device(&[75; 32], &private().public_key().unwrap()).unwrap();
    let before = f.scan().digest();
    store.db.commit_hook(Some(|| true)).unwrap();
    assert_eq!(
        store.finish_approval_poll(
            poll,
            PollResult::Request {
                request: &pending("request"),
                status: RequestStatus::Approved(&cipher)
            }
        ),
        Err(Error::CommitOutcomeUnknown)
    );
    assert!(
        store
            .open_approval_grant(store.token(), op(), &private())
            .is_err()
    );
    drop(store);
    assert_eq!(f.scan().digest(), before);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(state(&store).phase, Phase::Waiting);
}

#[test]
fn approval_crash_child() {
    let Ok(path) = std::env::var("PHI_APPROVAL_CRASH_DATA") else {
        return;
    };
    let path = PathBuf::from(path);
    let mut lock = locking::AccountLock::acquire(path.parent().unwrap()).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let step = std::env::var("PHI_APPROVAL_CRASH_STEP").unwrap();
    let before = std::env::var("PHI_APPROVAL_CRASH_WHEN").unwrap() == "before_commit";
    let create = if step == "capture" {
        Some(post(&mut store))
    } else {
        listed(&mut store, &[]);
        None
    };
    if before {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(71) }))
            .unwrap();
    }
    if let Some(create) = create {
        store
            .finish_approval_create(create, CreateResult::Created("server-id"))
            .unwrap();
    } else {
        store.issue_approval_create(store.token(), op()).unwrap();
    }
    std::process::exit(72);
}

#[test]
fn process_exit_before_commit_and_before_ack_preserves_dispatch_and_exact_id_evidence() {
    for step in ["dispatch", "capture"] {
        for when in ["before_commit", "before_ack"] {
            let f = Fixture::new();
            {
                let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
                let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
                let mut store = Store::open(&mut control, &f.path).unwrap();
                stage(&mut store);
            }
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "data::tests::approval_tests::approval_crash_child",
                    "--nocapture",
                ])
                .env("PHI_APPROVAL_CRASH_DATA", &f.path)
                .env("PHI_APPROVAL_CRASH_STEP", step)
                .env("PHI_APPROVAL_CRASH_WHEN", when)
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
            let phase = match (step, when) {
                ("dispatch", "before_commit") => Phase::ReadyToCreate,
                ("capture", "before_ack") => Phase::Waiting,
                _ => Phase::CreationUncertain,
            };
            assert_eq!(state(&store).phase, phase);
            assert_eq!(
                state(&store).request_id.as_deref(),
                if phase == Phase::Waiting {
                    Some("server-id")
                } else {
                    None
                }
            );
            assert!(store.issue_approval_create(store.token(), op()).is_err());
        }
    }
}

#[test]
fn existing_bootstrap_can_join_only_after_conflict_without_changing_device_identity() {
    use phi_core::keys::bootstrap::{AccountEnvelope, Draft};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let parent = OperationId::from_bytes([180; 16]);
    let (draft, _) = Draft::generate(private().public_key().unwrap()).unwrap();
    store
        .stage_bootstrap(store.token(), parent, &draft)
        .unwrap();
    assert!(
        store
            .stage_legacy_approval(store.token(), op(), draft.device(), "n", "mac")
            .is_err()
    );
    let create = store.issue_bootstrap_create(store.token(), parent).unwrap();
    store
        .finish_bootstrap_create(create, enrollment::CreateResult::AlreadyExists)
        .unwrap();
    let lookup = store.issue_bootstrap_lookup(store.token(), parent).unwrap();
    store
        .finish_bootstrap_lookup(
            lookup,
            Some(&AccountEnvelope {
                kdf_version: "hkdf-sha256-v1".into(),
                salt: vec![8; 16],
                recovery_envelope: vec![9; 61],
            }),
        )
        .unwrap();
    let wrong = DevicePrivateKey::from_bytes(&[22; 32])
        .unwrap()
        .public_key()
        .unwrap();
    assert!(
        store
            .stage_legacy_approval(store.token(), op(), &wrong, "n", "mac")
            .is_err()
    );
    assert_eq!(stage(&mut store).enrollment_epoch, 2);
    store.cancel_approval(store.token(), op()).unwrap();
    assert!(
        store
            .stage_legacy_approval(store.token(), next_op(), &wrong, "n", "mac")
            .is_err()
    );
    store
        .stage_legacy_approval(store.token(), next_op(), draft.device(), "n", "mac")
        .unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn malformed_lists_and_auth_failures_retire_permits_without_losing_the_request() {
    for variant in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        stage(&mut store);
        listed(&mut store, &[]);
        let list = store.issue_approval_list(store.token(), op()).unwrap();
        let mut rows = vec![pending("valid")];
        match variant {
            0 => rows[0].request_id.clear(),
            1 => rows.push(pending("valid")),
            _ => (),
        }
        let result = store.finish_approval_list(
            list,
            match variant {
                2 => ListResult::Unauthorized,
                3 => ListResult::Unavailable,
                _ => ListResult::Pending(&rows),
            },
        );
        assert_eq!(result.is_ok(), variant >= 2);
        assert!(store.issue_approval_create(store.token(), op()).is_err());
        let create = post(&mut store);
        store
            .finish_approval_create(create, CreateResult::Created("request"))
            .unwrap();
        let poll = store.issue_approval_poll(store.token(), op()).unwrap();
        let cipher = seal_device(&[84; 32], &private().public_key().unwrap()).unwrap();
        store
            .finish_approval_poll(
                poll,
                PollResult::Request {
                    request: &pending("request"),
                    status: RequestStatus::Approved(&cipher),
                },
            )
            .unwrap();
        store
            .open_approval_grant(store.token(), op(), &private())
            .unwrap();
        let poll = store.issue_approval_poll(store.token(), op()).unwrap();
        store
            .finish_approval_poll(poll, PollResult::Unauthorized)
            .unwrap();
        assert!(
            store
                .open_approval_grant(store.token(), op(), &private())
                .is_err()
        );
        assert_eq!(state(&store).request_id.as_deref(), Some("request"));
    }
}

#[test]
fn approved_ciphertext_is_immutable_and_secrets_never_enter_the_journal() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    stage(&mut store);
    let create = post(&mut store);
    store
        .finish_approval_create(create, CreateResult::Created("request"))
        .unwrap();
    let cipher = seal_device(&[92; 32], &private().public_key().unwrap()).unwrap();
    let poll = store.issue_approval_poll(store.token(), op()).unwrap();
    store
        .finish_approval_poll(
            poll,
            PollResult::Request {
                request: &pending("request"),
                status: RequestStatus::Approved(&cipher),
            },
        )
        .unwrap();
    let key = store
        .open_approval_grant(store.token(), op(), &private())
        .unwrap();
    let other = seal_device(&[93; 32], &private().public_key().unwrap()).unwrap();
    let poll = store.issue_approval_poll(store.token(), op()).unwrap();
    assert!(
        store
            .finish_approval_poll(
                poll,
                PollResult::Request {
                    request: &pending("request"),
                    status: RequestStatus::Approved(&other)
                }
            )
            .is_err()
    );
    assert!(
        store
            .open_approval_grant(store.token(), op(), &private())
            .is_err()
    );
    for path in [&f.path, &PathBuf::from(format!("{}-wal", f.path.display()))] {
        if let Ok(bytes) = fs::read(path) {
            assert!(
                !bytes
                    .windows(32)
                    .any(|v| v == key.expose() || v == private().expose())
            );
        }
    }
}

#[test]
fn late_create_cannot_acknowledge_an_uncommitted_cancel_or_disturb_the_next_epoch() {
    for failed_cancel in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        stage(&mut store);
        let create = post(&mut store);
        listed(&mut store, &[pending("original")]);
        if failed_cancel {
            let cipher = seal_device(&[56; 32], &private().public_key().unwrap()).unwrap();
            let poll = store.issue_approval_poll(store.token(), op()).unwrap();
            store
                .finish_approval_poll(
                    poll,
                    PollResult::Request {
                        request: &pending("original"),
                        status: RequestStatus::Approved(&cipher),
                    },
                )
                .unwrap();
            store.failure = Some(Failure::Row);
            assert!(store.cancel_approval(store.token(), op()).is_err());
            assert!(
                store
                    .finish_approval_create(create, CreateResult::Created("original"))
                    .is_err(),
                "a local latch is not a durable cancellation receipt"
            );
            store.failure = None;
            assert_eq!(state(&store).phase, Phase::Granted);
            assert!(
                store
                    .open_approval_grant(store.token(), op(), &private())
                    .is_err()
            );
            store.cancel_approval(store.token(), op()).unwrap();
        } else {
            store.cancel_approval(store.token(), op()).unwrap();
            let deny = store
                .issue_approval_withdrawal(store.token(), op())
                .unwrap();
            store
                .finish_approval_withdrawal(deny, WithdrawalResult::NotPending)
                .unwrap();
            store
                .stage_legacy_approval(
                    store.token(),
                    next_op(),
                    &private().public_key().unwrap(),
                    "n",
                    "mac",
                )
                .unwrap();
            let list = store.issue_approval_list(store.token(), next_op()).unwrap();
            store
                .finish_approval_list(list, ListResult::Pending(&[]))
                .unwrap();
            assert_eq!(
                store
                    .finish_approval_create(create, CreateResult::Created("original"))
                    .unwrap()
                    .phase,
                Phase::Cancelled
            );
            store
                .issue_approval_create(store.token(), next_op())
                .unwrap();
        }
    }
}

#[path = "data_approval_recovery_tests.rs"]
mod recovery_tests;
