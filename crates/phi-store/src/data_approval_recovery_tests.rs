use super::*;
use approval::{OperationAttempt, OperationResult, Protocol};

#[derive(Default)]
struct Service {
    binding: Option<(OperationId, Vec<u8>, String, String)>,
    cancelled: bool,
    created: usize,
}
impl Service {
    fn put(&mut self, attempt: &OperationAttempt) -> bool {
        let input = (
            attempt.operation(),
            attempt.device().as_bytes().to_vec(),
            attempt.name().into(),
            attempt.platform().into(),
        );
        if let Some(binding) = &self.binding {
            assert_eq!(*binding, input);
        } else {
            self.binding = Some(input);
            self.created += 1;
        }
        self.cancelled |= attempt.cancelled();
        self.cancelled
    }
}
fn stage_recoverable(store: &mut Store<'_, '_>) {
    let result = store
        .stage_approval(
            store.token(),
            op(),
            &private().public_key().unwrap(),
            "Synthetic device",
            "mac",
        )
        .unwrap();
    assert_eq!(result.protocol, Protocol::Recoverable);
    listed(store, &[]);
}
fn received(store: &mut Store<'_, '_>, a: OperationAttempt, cancelled: bool) -> approval::Approval {
    store
        .finish_approval_operation(
            a,
            OperationResult::Receipt {
                operation: op(),
                request_id: "exact-service-request",
                cancelled,
            },
        )
        .unwrap()
}

#[test]
fn restored_waiting_journal_requires_server_cancellation_evidence_before_grant() {
    for cancelled in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        stage_recoverable(&mut store);
        let put = store.issue_approval_operation(store.token(), op()).unwrap();
        received(&mut store, put, false);
        drop(store);
        // This is the older Waiting state restored locally after the service
        // cancelled an already-approved request. No PUT is admitted in Waiting.
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let grant = seal_device(&[83; 32], &private().public_key().unwrap()).unwrap();
        let poll = store.issue_approval_poll(store.token(), op()).unwrap();
        assert!(
            store
                .finish_approval_poll(
                    poll,
                    PollResult::Request {
                        request: &pending("exact-service-request"),
                        status: RequestStatus::Approved(&grant),
                    }
                )
                .is_err()
        );
        let poll = store.issue_approval_poll(store.token(), op()).unwrap();
        store
            .finish_approval_poll(
                poll,
                PollResult::Operation {
                    request: &pending("exact-service-request"),
                    status: RequestStatus::Approved(&grant),
                    cancelled,
                },
            )
            .unwrap();
        assert_eq!(
            store
                .open_approval_grant(store.token(), op(), &private())
                .is_ok(),
            !cancelled
        );
        assert_eq!(
            store
                .stage_approval_registration(
                    store.token(),
                    next_op(),
                    op(),
                    &private(),
                    "device",
                    "mac"
                )
                .is_ok(),
            !cancelled
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn recoverable_approval_finds_terminal_request_after_lost_response_and_restart() {
    for terminal in ["approved", "denied", "expired", "cancelled"] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let mut service = Service::default();
        stage_recoverable(&mut store);
        assert!(store.issue_approval_create(store.token(), op()).is_err());
        let lost = store.issue_approval_operation(store.token(), op()).unwrap();
        assert!(!service.put(&lost));
        if terminal == "cancelled" {
            // A restored pre-cancellation local journal must respect a retained
            // service cancellation instead of reviving approval permissions.
            service.cancelled = true;
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(store.issue_approval_list(store.token(), op()).is_err());
        let retry = store.issue_approval_operation(store.token(), op()).unwrap();
        let cancelled = service.put(&retry);
        if terminal == "cancelled" {
            assert_eq!(
                received(&mut store, retry, cancelled).phase,
                Phase::Cancelled
            );
            assert_eq!(service.created, 1);
            assert!(store.issue_approval_poll(store.token(), op()).is_err());
            drop(store);
            let store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(state(&store).phase, Phase::Cancelled);
            continue;
        }
        assert_eq!(received(&mut store, retry, cancelled).phase, Phase::Waiting);
        assert_eq!(service.created, 1);
        assert!(
            store
                .finish_approval_operation(lost, OperationResult::Unavailable)
                .is_err()
        );
        assert!(
            store
                .open_approval_grant(store.token(), op(), &private())
                .is_err()
        );
        let grant = seal_device(&[83; 32], &private().public_key().unwrap()).unwrap();
        let poll = store.issue_approval_poll(store.token(), op()).unwrap();
        assert_eq!(poll.request_id(), "exact-service-request");
        let status = match terminal {
            "approved" => RequestStatus::Approved(&grant),
            "denied" => RequestStatus::Denied,
            _ => RequestStatus::Expired,
        };
        let result = store
            .finish_approval_poll(
                poll,
                PollResult::Operation {
                    cancelled: false,
                    request: &pending("exact-service-request"),
                    status,
                },
            )
            .unwrap();
        if terminal == "approved" {
            assert_eq!(result.phase, Phase::Granted);
            assert_eq!(
                store
                    .open_approval_grant(store.token(), op(), &private())
                    .unwrap()
                    .expose(),
                &[83; 32]
            );
        } else {
            assert!(matches!(result.phase, Phase::Denied | Phase::Expired));
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert!(
            store
                .open_approval_grant(store.token(), op(), &private())
                .is_err()
        );
    }
}

#[test]
fn recoverable_approval_cancel_before_late_create_keeps_one_terminal_request() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let mut service = Service::default();
    stage_recoverable(&mut store);
    let original = store.issue_approval_operation(store.token(), op()).unwrap();
    store.cancel_approval(store.token(), op()).unwrap();
    let cancel = store.issue_approval_operation(store.token(), op()).unwrap();
    assert!(cancel.cancelled());
    assert!(service.put(&cancel));
    assert_eq!(received(&mut store, cancel, true).phase, Phase::Cancelled);
    assert!(service.put(&original));
    assert_eq!(service.created, 1);
    assert!(
        store
            .finish_approval_operation(
                original,
                OperationResult::Receipt {
                    operation: op(),
                    request_id: "exact-service-request",
                    cancelled: true
                }
            )
            .is_err()
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(state(&store).phase, Phase::Cancelled);
    assert!(
        store
            .open_approval_grant(store.token(), op(), &private())
            .is_err()
    );
}

fn approved_recoverable(store: &mut Store<'_, '_>) {
    stage_recoverable(store);
    let attempt = store.issue_approval_operation(store.token(), op()).unwrap();
    received(store, attempt, false);
    let grant = seal_device(&[83; 32], &private().public_key().unwrap()).unwrap();
    let poll = store.issue_approval_poll(store.token(), op()).unwrap();
    store
        .finish_approval_poll(
            poll,
            PollResult::Operation {
                cancelled: false,
                request: &pending("exact-service-request"),
                status: RequestStatus::Approved(&grant),
            },
        )
        .unwrap();
}

#[test]
fn recoverable_approval_failed_cancel_control_read_retires_grant_and_child_permissions() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    approved_recoverable(&mut store);
    assert!(
        store
            .open_approval_grant(store.token(), op(), &private())
            .is_ok()
    );
    let db = Connection::open(f.dir.join("control.sqlite")).unwrap();
    db.execute_batch("ALTER TABLE control_meta RENAME TO unavailable_control")
        .unwrap();
    assert!(store.cancel_approval(store.token(), op()).is_err());
    db.execute_batch("ALTER TABLE unavailable_control RENAME TO control_meta")
        .unwrap();
    assert!(
        store
            .open_approval_grant(store.token(), op(), &private())
            .is_err()
    );
    assert!(
        store
            .stage_approval_registration(
                store.token(),
                next_op(),
                op(),
                &private(),
                "device",
                "mac"
            )
            .is_err()
    );
    let attempt = store.issue_approval_operation(store.token(), op()).unwrap();
    assert!(attempt.cancelled());
    received(&mut store, attempt, true);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(state(&store).phase, Phase::Cancelled);
}

#[test]
fn recoverable_approval_write_failures_keep_one_server_request_and_no_grant_permission() {
    for boundary in ["dispatch", "receipt", "cancel_receipt"] {
        for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let mut service = Service::default();
            stage_recoverable(&mut store);
            let result;
            let before;
            if boundary == "dispatch" {
                before = f.scan();
                store.failure = Some(failure);
                result = store
                    .issue_approval_operation(store.token(), op())
                    .map(|_| ());
            } else {
                let first = store.issue_approval_operation(store.token(), op()).unwrap();
                service.put(&first);
                let attempt = if boundary == "cancel_receipt" {
                    store.cancel_approval(store.token(), op()).unwrap();
                    store.issue_approval_operation(store.token(), op()).unwrap()
                } else {
                    first
                };
                let cancelled = service.put(&attempt);
                before = f.scan();
                store.failure = Some(failure);
                result = store
                    .finish_approval_operation(
                        attempt,
                        OperationResult::Receipt {
                            operation: op(),
                            request_id: "exact-service-request",
                            cancelled,
                        },
                    )
                    .map(|_| ());
            }
            assert!(result.is_err());
            store.failure = None;
            if failure != Failure::Commit {
                assert_eq!(f.scan(), before);
            }
            assert!(
                store
                    .open_approval_grant(store.token(), op(), &private())
                    .is_err()
            );
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            if state(&store).phase == Phase::ReadyToCreate {
                listed(&mut store, &[]);
            }
            if state(&store).phase != Phase::Waiting {
                let retry = store.issue_approval_operation(store.token(), op()).unwrap();
                let cancelled = service.put(&retry);
                received(&mut store, retry, cancelled);
            }
            assert_eq!(service.created, 1);
            assert_eq!(
                state(&store).phase,
                if boundary == "cancel_receipt" {
                    Phase::Cancelled
                } else {
                    Phase::Waiting
                }
            );
            assert!(
                store
                    .open_approval_grant(store.token(), op(), &private())
                    .is_err()
            );
        }
    }
}

#[test]
fn recoverable_approval_legacy_history_and_wrong_receipts_never_fall_back_or_rebind() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let legacy = stage(&mut store);
    assert_eq!(legacy.protocol, Protocol::Legacy);
    let before = f.scan();
    assert_eq!(
        store
            .stage_approval(
                store.token(),
                op(),
                &legacy.device,
                &legacy.name,
                &legacy.platform
            )
            .unwrap(),
        legacy
    );
    assert!(store.issue_approval_operation(store.token(), op()).is_err());
    assert_eq!(f.scan(), before);
    store.cancel_approval(store.token(), op()).unwrap();
    let id = next_op();
    store
        .stage_approval(store.token(), id, &legacy.device, "new", "mac")
        .unwrap();
    let list = store.issue_approval_list(store.token(), id).unwrap();
    store
        .finish_approval_list(list, ListResult::Pending(&[]))
        .unwrap();
    for result in [OperationResult::Unavailable, OperationResult::Unauthorized] {
        let a = store.issue_approval_operation(store.token(), id).unwrap();
        let _ = store.finish_approval_operation(a, result);
        assert!(store.issue_approval_create(store.token(), id).is_err());
        assert!(store.issue_approval_list(store.token(), id).is_err());
        assert!(
            store
                .open_approval_grant(store.token(), id, &private())
                .is_err()
        );
    }
    let a = store.issue_approval_operation(store.token(), id).unwrap();
    assert!(
        store
            .finish_approval_operation(
                a,
                OperationResult::Receipt {
                    operation: op(),
                    request_id: "wrong-operation",
                    cancelled: false
                }
            )
            .is_err()
    );
    let a = store.issue_approval_operation(store.token(), id).unwrap();
    store
        .finish_approval_operation(
            a,
            OperationResult::Receipt {
                operation: id,
                request_id: "original",
                cancelled: false,
            },
        )
        .unwrap();
    store.cancel_approval(store.token(), id).unwrap();
    assert!(store.issue_approval_withdrawal(store.token(), id).is_err());
    for (request_id, cancelled) in [("changed", true), ("original", false)] {
        let a = store.issue_approval_operation(store.token(), id).unwrap();
        assert!(
            store
                .finish_approval_operation(
                    a,
                    OperationResult::Receipt {
                        operation: id,
                        request_id,
                        cancelled
                    }
                )
                .is_err()
        );
    }
    let a = store.issue_approval_operation(store.token(), id).unwrap();
    assert_eq!(
        store
            .finish_approval_operation(
                a,
                OperationResult::Receipt {
                    operation: id,
                    request_id: "original",
                    cancelled: true
                }
            )
            .unwrap()
            .phase,
        Phase::Cancelled
    );
}

#[test]
fn recoverable_approval_crash_child() {
    let Ok(path) = std::env::var("PHI_APPROVAL_OPERATION_DATA") else {
        return;
    };
    let path = PathBuf::from(path);
    let mut lock = locking::AccountLock::acquire(path.parent().unwrap()).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let step = std::env::var("PHI_APPROVAL_OPERATION_STEP").unwrap();
    if step == "dispatch" {
        listed(&mut store, &[]);
    }
    let attempt = if step == "dispatch" {
        None
    } else {
        Some(store.issue_approval_operation(store.token(), op()).unwrap())
    };
    if std::env::var("PHI_APPROVAL_OPERATION_WHEN").unwrap() == "before_commit" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(81) }))
            .unwrap();
    }
    if step == "dispatch" {
        store.issue_approval_operation(store.token(), op()).unwrap();
    } else {
        received(&mut store, attempt.unwrap(), step == "cancel_receipt");
    }
    std::process::exit(82);
}

#[test]
fn recoverable_approval_process_exit_recovers_dispatch_receipt_and_cancellation() {
    for step in ["dispatch", "receipt", "cancel_receipt"] {
        for when in ["before_commit", "before_ack"] {
            let f = Fixture::new();
            let mut service = Service::default();
            {
                let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
                let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
                let mut store = Store::open(&mut control, &f.path).unwrap();
                stage_recoverable(&mut store);
                if step != "dispatch" {
                    let attempt = store.issue_approval_operation(store.token(), op()).unwrap();
                    service.put(&attempt);
                    if step == "cancel_receipt" {
                        store.cancel_approval(store.token(), op()).unwrap();
                        let cancel = store.issue_approval_operation(store.token(), op()).unwrap();
                        assert!(service.put(&cancel));
                    }
                }
            }
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "data::tests::approval_tests::recovery_tests::recoverable_approval_crash_child",
                    "--nocapture",
                ])
                .env("PHI_APPROVAL_OPERATION_DATA", &f.path)
                .env("PHI_APPROVAL_OPERATION_STEP", step)
                .env("PHI_APPROVAL_OPERATION_WHEN", when)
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
            let expected = match (step, when) {
                ("dispatch", "before_commit") => Phase::ReadyToCreate,
                ("receipt", "before_ack") => Phase::Waiting,
                ("cancel_receipt", "before_ack") => Phase::Cancelled,
                _ => Phase::CreationUncertain,
            };
            assert_eq!(state(&store).phase, expected);
            if expected == Phase::ReadyToCreate {
                listed(&mut store, &[]);
            }
            if expected != Phase::Waiting {
                let attempt = store.issue_approval_operation(store.token(), op()).unwrap();
                let cancelled = service.put(&attempt);
                received(&mut store, attempt, cancelled);
            }
            assert_eq!(service.created, 1);
            assert_eq!(
                state(&store).phase,
                if step == "cancel_receipt" {
                    Phase::Cancelled
                } else {
                    Phase::Waiting
                }
            );
            assert!(
                store
                    .open_approval_grant(store.token(), op(), &private())
                    .is_err()
            );
        }
    }
}

#[test]
fn recoverable_approval_cross_account_and_corrupt_history_never_restore_permissions() {
    for variant in 0..5 {
        let f = Fixture::new();
        let other = Fixture::new_named("other");
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        stage_recoverable(&mut store);
        let attempt = store.issue_approval_operation(store.token(), op()).unwrap();
        let mut other_lock = locking::AccountLock::acquire(&other.dir).unwrap();
        let mut other_control = ControlStore::open(&mut other_lock, &other.identity).unwrap();
        let mut other_store = Store::open(&mut other_control, &other.path).unwrap();
        let before = other.scan();
        assert!(
            other_store
                .finish_approval_operation(
                    attempt,
                    OperationResult::Receipt {
                        operation: op(),
                        request_id: "foreign-result",
                        cancelled: true
                    }
                )
                .is_err()
        );
        assert_eq!(other.scan(), before);
        drop(store);
        let db = f.connection();
        match variant {
            0 => {
                db.execute(
                    "UPDATE lifecycle_journals SET format_version=1 WHERE kind=3",
                    [],
                )
                .unwrap();
            }
            1 => {
                db.execute(
                    "UPDATE lifecycle_journals SET security_generation=99 WHERE kind=3",
                    [],
                )
                .unwrap();
            }
            2 => {
                db.execute(
                    "UPDATE lifecycle_journals SET request_id='unbound' WHERE kind=3",
                    [],
                )
                .unwrap();
            }
            _ => {
                let (mut bytes,stage,epoch,security,attempt):(Vec<u8>,i64,i64,i64,i64)=db.query_row("SELECT evidence,stage,enrollment_epoch,security_generation,attempt_count FROM lifecycle_journals WHERE kind=3",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap();
                // Valid checksum, invalid v2 semantics: a posted operation may
                // never recover by a legacy list or legacy withdrawal effect.
                bytes[b"phi-approval-operation-v2\0".len() + 33] = if variant == 3 { 1 } else { 2 };
                let mut h = Sha256::new();
                h.update(b"phi-approval-journal-v2\0");
                h.update(op().as_bytes());
                for n in [stage, epoch, security, attempt] {
                    h.update(n.to_be_bytes());
                }
                h.update(&bytes);
                let hash: [u8; 32] = h.finalize().into();
                db.execute(
                    "UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=3",
                    params![bytes, hash.as_slice()],
                )
                .unwrap();
            }
        }
        drop(db);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err());
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn definitive_operation_conflict_is_retained_and_admits_a_new_explicit_operation() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    stage_recoverable(&mut store);
    let a = store.issue_approval_operation(store.token(), op()).unwrap();
    assert_eq!(
        store.finish_approval_operation(a, OperationResult::Conflict),
        Err(Error::OperationIdConflict)
    );
    assert_eq!(state(&store).phase, Phase::Refused);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(store.issue_approval_operation(store.token(), op()).is_err());
    store
        .stage_approval(
            store.token(),
            next_op(),
            &private().public_key().unwrap(),
            "new",
            "mac",
        )
        .unwrap();
}
