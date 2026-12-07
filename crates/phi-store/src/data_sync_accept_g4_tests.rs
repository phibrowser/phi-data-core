//! Independent G4 acceptance probes (atomicity, process exit, stale callbacks).
//! Synthetic temporary stores and the in-process synthetic transport only.
use super::initial::scope_request;
use super::*;

fn ack_body(j: &journal::Journal) -> Vec<u8> {
    let entries: Vec<u8> = j
        .artifact
        .record()
        .entries
        .iter()
        .flat_map(|e| {
            let id = e
                .snapshot
                .base_server_id
                .clone()
                .unwrap_or_else(|| format!("server-{}", e.snapshot.key.tag().unwrap()));
            [
                vec![11],
                int(2, 1),
                bytes(3, id.as_bytes()),
                int(6, 2),
                vec![12],
            ]
            .concat()
        })
        .collect();
    [bytes(1, &entries), int(4, 0), bytes(6, b"birthday")].concat()
}

/// A23: no SQLite transaction is open while the host holds an Attempt.
#[test]
fn g4_no_transaction_is_held_while_attempts_are_in_flight() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &pin("a23-pin", "", "V", 100))],
    );
    edit(&mut store, "a23-pin", 231);
    assert!(store.db.is_autocommit());
    let (attempt, j) = issue(&mut store, &h, &private, 210);
    assert!(
        store.db.is_autocommit(),
        "transaction open across commit dispatch"
    );
    assert_eq!(
        complete(&mut store, attempt, &j, 2, 1).unwrap(),
        publish::Progress::Accepted
    );
    assert!(store.db.is_autocommit());
    let h = begin(&mut store, &private, &proof);
    assert!(store.db.is_autocommit());
    let pull = store.issue_sync_pull(store.token(), &h).unwrap();
    assert!(
        store.db.is_autocommit(),
        "transaction open across pull dispatch"
    );
    store.fail_sync_pull(pull).unwrap();
    assert!(store.db.is_autocommit());
}

/// A23 runtime guard: a pull or commit dispatch requested while a SQLite
/// transaction is open is refused before any session, journal or clock change,
/// and the same round dispatches normally once the transaction ends.
#[test]
fn g4_dispatch_is_refused_while_a_transaction_is_open() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &pin("a23-guard", "", "V", 100))],
    );
    edit(&mut store, "a23-guard", 231);
    let prepared = (0..16u8)
        .find_map(|offset| {
            match store
                .prepare_sync_next(
                    store.token(),
                    &h,
                    OperationId::from_bytes([210 + offset; 16]),
                    &private,
                )
                .unwrap()
            {
                Preparation::Ready(p) => Some(p),
                Preparation::Blocked(publish::Block::MetadataPending) => None,
                other => panic!("Pin publication: {other:?}"),
            }
        })
        .unwrap();
    let before = f.scan();
    let clock = store.control.state().unwrap();
    store.db.execute_batch("BEGIN").unwrap();
    assert!(matches!(
        store.issue_sync_commit(store.token(), prepared, &private),
        Err(Error::UnsupportedState)
    ));
    store.db.execute_batch("ROLLBACK").unwrap();
    assert_eq!(f.scan(), before);
    assert_eq!(store.control.state().unwrap(), clock);
    let (attempt, j) = issue(&mut store, &h, &private, 210);
    assert!(store.db.is_autocommit());
    assert_eq!(
        complete(&mut store, attempt, &j, 2, 1).unwrap(),
        publish::Progress::Accepted
    );
    let h = begin(&mut store, &private, &proof);
    let before = f.scan();
    store.db.execute_batch("BEGIN").unwrap();
    assert!(matches!(
        store.issue_sync_pull(store.token(), &h),
        Err(Error::UnsupportedState)
    ));
    store.db.execute_batch("ROLLBACK").unwrap();
    assert_eq!(f.scan(), before);
    let pull = store.issue_sync_pull(store.token(), &h).unwrap();
    assert!(store.db.is_autocommit());
    store.fail_sync_pull(pull).unwrap();
}

/// Publishes earlier non-Pin batches like `issue`, then returns the prepared
/// but not yet issued Pin batch.
fn g4_prepare_pin(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
    operation: u8,
) -> publish::Prepared {
    for offset in 0..16u8 {
        let prepared = match store
            .prepare_sync_next(
                store.token(),
                h,
                OperationId::from_bytes([operation + offset; 16]),
                private,
            )
            .unwrap()
        {
            Preparation::Ready(p) => p,
            Preparation::Blocked(publish::Block::MetadataPending) => continue,
            other => panic!("Pin publication: {other:?}"),
        };
        let batch: Vec<u8> = store
            .db
            .query_row(
                "SELECT batch_uuid FROM prepared_batches WHERE status=0",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let j = journal::read(&store.db, BatchId::from_bytes(batch.try_into().unwrap()))
            .unwrap()
            .unwrap();
        if j.artifact.record().entries[0].snapshot.key.kind == Kind::Pin {
            return prepared;
        }
        let a = store
            .issue_sync_commit(store.token(), prepared, private)
            .unwrap();
        assert_eq!(
            complete(store, a, &j, 2, 1).unwrap(),
            publish::Progress::Accepted
        );
    }
    panic!("no Pin request")
}
fn g4_digest(path: &Path) -> Vec<u8> {
    verification::scan(path, &snapshot::Control::default(), |_| {})
        .unwrap()
        .digest()
        .to_vec()
}

#[test]
fn g4_publication_exit_child() {
    let Ok(dir) = std::env::var("PHI_G4_PUBLICATION_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    let phase = std::env::var("PHI_G4_PUBLICATION_PHASE").unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut lock = locking::AccountLock::acquire(&dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let path = dir.join("data.sqlite");
    let mut store = Store::open(&mut control, &path).unwrap();
    // The whole round runs in this process, exactly as in the single-process
    // witnesses, so the first prepared batch is the Pin edit.
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &pin("g4-exit", "", "V", 100))],
    );
    edit(&mut store, "g4-exit", 231);
    let exit = || -> bool { std::process::exit(91) };
    if phase.starts_with("issue") {
        let prepared = g4_prepare_pin(&mut store, &h, &private, 210);
        let batch: Vec<u8> = store
            .db
            .query_row(
                "SELECT batch_uuid FROM prepared_batches WHERE status=0",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let j = journal::read(&store.db, BatchId::from_bytes(batch.try_into().unwrap()))
            .unwrap()
            .unwrap();
        fs::write(dir.join("g4-body"), j.artifact.request().body()).unwrap();
        fs::write(dir.join("g4-before.digest"), g4_digest(&path)).unwrap();
        if phase == "issue-uncommitted" {
            store.db.commit_hook(Some(exit)).unwrap();
        }
        store
            .issue_sync_commit(store.token(), prepared, &private)
            .unwrap();
        std::process::exit(92);
    }
    let (attempt, j) = issue(&mut store, &h, &private, 210);
    fs::write(dir.join("g4-body"), attempt.body()).unwrap();
    fs::write(dir.join("g4-before.digest"), g4_digest(&path)).unwrap();
    if phase == "finish-uncommitted" {
        store.db.commit_hook(Some(exit)).unwrap();
    }
    assert_eq!(
        complete(&mut store, attempt, &j, 2, 1).unwrap(),
        publish::Progress::Accepted
    );
    std::process::exit(92);
}

/// G4-F3: real process exit before and after COMMIT of sync publication issue
/// (durable attempt increment) and finish (ACK processing). An uncommitted
/// exit leaves the Store byte-identical; every case reopens, and a pending
/// request retries its exact frozen bytes or, once finished, nothing is left to
/// publish.
#[test]
fn g4_process_exit_around_publication_issue_and_finish() {
    for phase in [
        "issue-uncommitted",
        "issue-committed",
        "finish-uncommitted",
        "finish-committed",
    ] {
        let f = Fixture::new();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "data::tests::sync_tests::pin_tests::publication_tests::scope_tests::accept_g4::g4_publication_exit_child",
                "--nocapture",
            ])
            .env("PHI_G4_PUBLICATION_DIR", &f.dir)
            .env("PHI_G4_PUBLICATION_PHASE", phase)
            .output()
            .unwrap();
        let uncommitted = phase.ends_with("uncommitted");
        assert_eq!(
            child.status.code(),
            Some(if uncommitted { 91 } else { 92 }),
            "{phase}\n{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        if uncommitted {
            assert_eq!(
                f.scan().digest().as_slice(),
                fs::read(f.dir.join("g4-before.digest")).unwrap(),
                "{phase}"
            );
        }
        let exact = fs::read(f.dir.join("g4-body")).unwrap();
        assert!(
            exact.windows(7).any(|w| w == b"phi-pin"),
            "{phase}: the child must have dispatched the Pin batch"
        );
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let private = DevicePrivateKey::from_bytes(&[101; 32]).unwrap();
        let proof = fresh(&mut store, &private);
        let h = drain(&mut store, &private, &proof, &[]);
        if phase == "finish-committed" {
            let next = store
                .prepare_sync_next(
                    store.token(),
                    &h,
                    OperationId::from_bytes([240; 16]),
                    &private,
                )
                .unwrap();
            assert!(matches!(next, Preparation::NoChange), "{phase}: {next:?}");
        } else {
            let (retry, restored) = issue(&mut store, &h, &private, 220);
            assert_eq!(retry.body(), exact, "{phase}");
            assert_eq!(
                complete(&mut store, retry, &restored, 2, 1).unwrap(),
                publish::Progress::Accepted,
                "{phase}"
            );
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = drain(&mut store, &private, &proof, &[]);
        let next = store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([241; 16]),
                &private,
            )
            .unwrap();
        assert!(matches!(next, Preparation::NoChange), "{phase}: {next:?}");
    }
}

/// A6: Attempts from a previous Store session are refused without mutation;
/// the new session retries the exact durable bytes.
#[test]
fn g4_previous_session_attempts_are_refused_without_mutation() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &pin("stale-pin", "", "V", 100))],
    );
    edit(&mut store, "stale-pin", 231);
    let (attempt, j) = issue(&mut store, &h, &private, 210);
    let exact = attempt.body().to_vec();
    let body = ack_body(&j);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan();
    let clock = store.control.state().unwrap();
    let late = store.finish_sync_commit(
        attempt,
        HttpResponse {
            headers: &[],
            received: ReceivedAt {
                wall_ms: 1000,
                monotonic_ms: 0,
            },
            status: 200,
            body: &body,
        },
    );
    assert!(matches!(late, Err(Error::StaleSession)), "{late:?}");
    assert_eq!(f.scan(), before);
    assert_eq!(store.control.state().unwrap(), clock);
    assert_eq!(
        journal::read(&store.db, j.artifact.record().context.batch)
            .unwrap()
            .unwrap()
            .status,
        journal::Status::OutcomeUnknown
    );
    // A stale pull from the old session, delivered after reopen.
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    let pull = store.issue_sync_pull(store.token(), &h).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan();
    let late_page = page(
        b"late-session",
        false,
        &[arrival(3, &pin("stale-pin", "", "Z", 900))],
    );
    let late = store.finish_sync_pull(
        pull,
        HttpResponse {
            headers: &[],
            received: ReceivedAt {
                wall_ms: 1000,
                monotonic_ms: 0,
            },
            status: 200,
            body: &late_page,
        },
        &private,
    );
    assert!(matches!(late, Err(Error::StaleSession)), "{late:?}");
    assert_eq!(f.scan(), before);
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof, &[]);
    let (retry, restored) = issue(&mut store, &h, &private, 220);
    assert_eq!(retry.body(), exact);
    assert_eq!(
        complete(&mut store, retry, &restored, 2, 1).unwrap(),
        publish::Progress::Accepted
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

/// A6: two accounts with identical Store UUIDs and local Pin IDs. An Attempt of
/// account A is refused by account B and does not retire B's own round.
#[test]
fn g4_other_account_attempt_is_refused_and_cannot_retire_the_current_round() {
    let fa = Fixture::new_named("account-a");
    let fb = Fixture::new_named("account-b");
    let mut lock_a = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut control_a = ControlStore::open(&mut lock_a, &fa.identity).unwrap();
    let mut a = Store::open(&mut control_a, &fa.path).unwrap();
    let mut lock_b = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut control_b = ControlStore::open(&mut lock_b, &fb.identity).unwrap();
    let mut b = Store::open(&mut control_b, &fb.path).unwrap();
    assert_eq!(a.token().store, b.token().store);
    let mut rounds = Vec::new();
    for store in [&mut a, &mut b] {
        let (private, proof) = paired(store);
        app_scope(store);
        let h = drain(
            store,
            &private,
            &proof,
            &[arrival(1, &pin("same-pin", "", "V", 100))],
        );
        edit(store, "same-pin", 231);
        rounds.push((private, h));
    }
    assert_eq!(local(&a.db, "same-pin"), local(&b.db, "same-pin"));
    let (attempt_a, ja) = issue(&mut a, &rounds[0].1, &rounds[0].0, 210);
    let (attempt_b, jb) = issue(&mut b, &rounds[1].1, &rounds[1].0, 210);
    assert_eq!(
        ja.artifact.record().context.batch,
        jb.artifact.record().context.batch
    );
    let before_b = fb.scan();
    let foreign = b.finish_sync_commit(
        attempt_a,
        HttpResponse {
            headers: &[],
            received: ReceivedAt {
                wall_ms: 1000,
                monotonic_ms: 0,
            },
            status: 200,
            body: &ack_body(&ja),
        },
    );
    assert!(matches!(foreign, Err(Error::StaleSession)), "{foreign:?}");
    assert_eq!(fb.scan(), before_b);
    // B's own in-flight attempt still completes; A is untouched.
    let before_a = fa.scan();
    assert_eq!(
        complete(&mut b, attempt_b, &jb, 2, 1).unwrap(),
        publish::Progress::Accepted
    );
    assert_eq!(fa.scan(), before_a);
    assert!(matches!(
        a.issue_sync_pull(a.token(), &rounds[1].1),
        Err(Error::StaleSession)
    ));
    assert_eq!(fa.scan(), before_a);
}

fn apply_fixture(store: &mut Store<'_, '_>) -> (Request, Outcome) {
    let (private, proof) = paired(store);
    app_scope(store);
    let h = drain(
        store,
        &private,
        &proof,
        &[arrival(1, &pin("apply-pin", "", "V", 100))],
    );
    claim_tests::settle_empty(store, &h, &private);
    let apply = scope_request(store, phi_core::pins::Scope::Profile, 242);
    let result = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
    (apply, result)
}

/// A3: same operation ID with a conflicting body never double-applies; exact
/// retry after reopen returns the exact receipt without writes.
#[test]
fn g4_scope_apply_operation_reuse_with_conflicting_body_is_refused() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (apply, result) = apply_fixture(&mut store);
    let before = f.scan();
    let mut guarded = apply.clone();
    guarded.expected_revision = Some(result.revision());
    let mut other_revision = apply.clone();
    let Command::ApplyPinScope(scope) = &mut other_revision.command else {
        panic!()
    };
    scope.desired_revision = result.revision();
    let edit = Request {
        command: Command::EditPin(phi_core::pins::Edit {
            id: LocalTabId::new(local(&store.db, "apply-pin")).unwrap(),
            owner: phi_core::pins::Owner::App,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            title: Some("conflicting body".into()),
            url: None,
        }),
        ..apply.clone()
    };
    for conflicting in [guarded, other_revision, edit] {
        let got = store.execute_at(store.token(), &conflicting, date());
        assert!(matches!(got, Err(Error::OperationIdConflict)), "{got:?}");
        assert_eq!(f.scan(), before);
    }
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        result
    );
    assert_eq!(f.scan(), before);
}

/// A committed Apply with its receipt deleted is refused on retry and at
/// mount, never rebuilt.
#[test]
fn g4_missing_scope_apply_receipt_is_refused() {
    missing_scope_apply_evidence(1);
}

/// A committed Apply with its kind-31 completion proof deleted must be refused
/// on retry and at mount (G4-F1).
#[test]
fn g4_missing_scope_apply_proof_is_refused() {
    missing_scope_apply_evidence(0);
}

/// G4-F1 exception: a native/imported baseline scope and generation carries no
/// Rust conversion history. It mounts, and a choice made from it is admitted.
#[test]
fn g4_native_seed_scope_without_history_mounts() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    {
        let mut store = Store::open(&mut control, &f.path).unwrap();
        app_scope(&mut store);
        store
            .commit_lifecycle(|db| {
                db.execute("UPDATE data_settings SET scope_generation=7", [])?;
                Ok(())
            })
            .unwrap();
    }
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert_eq!(state.actual, phi_core::pins::Scope::App);
    assert_eq!(state.generation.get(), 7);
    assert!(state.pending.is_none());
    let pending = request_scope(&mut store, phi_core::pins::Scope::Profile);
    assert_eq!(pending.intent.generation.get(), 7);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

/// G4-F1 exception: cancellation advances generation without a conversion.
/// After one proven Apply, a cancelled choice leaves generation ahead of the
/// proof count; the store still mounts and admits a new choice.
#[test]
fn g4_cancellation_after_conversion_mounts_without_another_proof() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    apply_fixture(&mut store);
    let before = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert_eq!(before.actual, phi_core::pins::Scope::Profile);
    let pending = request_scope(&mut store, phi_core::pins::Scope::App);
    cancel_scope(&mut store, &pending);
    let after = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert_eq!(after.actual, phi_core::pins::Scope::Profile);
    assert_eq!(after.generation.get(), before.generation.get() + 1);
    assert!(after.pending.is_none());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.inspect_pin_scope(store.token()).unwrap(),
        Some(after.clone())
    );
    let again = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([249; 16]),
        expected_revision: None,
        command: Command::ChangePinScope(phi_core::pins::scope::ChangeScope {
            source: after.actual,
            target: phi_core::pins::Scope::Space,
            generation: after.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &again, date()).unwrap(),
        Outcome::PinScopeRequested { .. }
    ));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

fn missing_scope_apply_evidence(case: u8) {
    {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (apply, _) = apply_fixture(&mut store);
        let op = apply.operation.as_bytes().to_vec();
        let origins_before = crate::data::scope_conversion::origins(&store.db).map(|o| o.len());
        eprintln!("G4-PROBE case {case}: origins before deletion={origins_before:?}");
        if case == 0 {
            assert_eq!(
                store
                    .db
                    .execute(
                        "DELETE FROM lifecycle_journals WHERE kind=31 AND target_identity=?",
                        [&op]
                    )
                    .unwrap(),
                1
            );
        } else {
            assert_eq!(
                store
                    .db
                    .execute("DELETE FROM command_receipts WHERE operation_uuid=?", [&op])
                    .unwrap(),
                1
            );
        }
        let before = f.scan();
        let retry = store.execute_at(store.token(), &apply, date());
        assert!(retry.is_err(), "case {case}: {retry:?}");
        assert_eq!(f.scan(), before, "case {case}");
        drop(store);
        let reopened = Store::open(&mut control, &f.path);
        let refused = reopened.is_err();
        match reopened {
            Ok(mut store) => {
                // Report what the mounted store then permits.
                let retry = store.execute_at(store.token(), &apply, date());
                let state = store.inspect_pin_scope(store.token());
                let origins = crate::data::scope_conversion::origins(&store.db).map(|o| o.len());
                let back = Request {
                    store: store.token.store,
                    operation: OperationId::from_bytes([250; 16]),
                    expected_revision: None,
                    command: Command::ChangePinScope(phi_core::pins::scope::ChangeScope {
                        source: phi_core::pins::Scope::Profile,
                        target: phi_core::pins::Scope::App,
                        generation: state.as_ref().unwrap().as_ref().unwrap().generation,
                        preferred_profile: None,
                        preferred_space: None,
                    }),
                };
                let change = store.execute_at(store.token(), &back, date());
                eprintln!(
                    "G4-PROBE case {case}: mount ACCEPTED; retry={retry:?}; scope={state:?}; origins={origins:?}; change_back={change:?}"
                );
            }
            Err(e) => eprintln!("G4-PROBE case {case}: mount refused: {e:?}"),
        }
        assert!(refused, "case {case}: mount accepted missing evidence");
        assert_eq!(f.scan(), before, "case {case}");
    }
}

#[test]
fn g4_pending_landing_exit_child() {
    let Ok(dir) = std::env::var("PHI_G4_PENDING_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    let phase = std::env::var("PHI_G4_PENDING_PHASE").unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut lock = locking::AccountLock::acquire(&dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let path = dir.join("data.sqlite");
    let mut store = Store::open(&mut control, &path).unwrap();
    let private = DevicePrivateKey::from_bytes(&[101; 32]).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    fs::write(
        dir.join("g4-before.digest"),
        verification::scan(&path, &snapshot::Control::default(), |_| {})
            .unwrap()
            .digest(),
    )
    .unwrap();
    if phase == "uncommitted" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(83) }))
            .unwrap();
    }
    finish(&mut store, &h, &private, &pending_page()).unwrap();
    std::process::exit(84);
}
/// Held while the choice is pending (owner decision 2026-10-30); the unclaimed
/// target-owned input becomes admissible after Apply.
fn held_input() -> Vec<u8> {
    let mut e = PhiEntity::decode(&super::super::super::orphan_tests::owned(
        "g4-held",
        PinOwner::Profile("account-default".into()),
    ))
    .unwrap();
    let Some(EntityKind::PinTab(p)) = &mut e.kind else {
        panic!()
    };
    p.rank = Some(SettingValue::string("W", 200));
    e.encode()
}
fn pending_page() -> Vec<u8> {
    page(b"g4-pending-landing", false, &[arrival(1, &held_input())])
}
fn held_count(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
fn title_count(store: &Store<'_, '_>, title: &str) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM tab_rows WHERE title=?",
            [title],
            |r| r.get(0),
        )
        .unwrap()
}
fn rank_of(store: &Store<'_, '_>) -> String {
    store
        .db
        .query_row(
            "SELECT server_payload FROM entity_cursors WHERE kind=4 AND identity=?",
            [key("g4-pending")],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .map(|raw| {
            let Some(EntityKind::PinTab(p)) = PhiEntity::decode(&raw).unwrap().kind else {
                panic!()
            };
            value(&p.rank).str().to_owned()
        })
        .unwrap()
}

/// Process exit in the window between a page that holds Pin input under a
/// pending choice (owner decision 2026-10-30) and the later conversion Apply.
#[test]
fn g4_process_exit_between_pending_scope_landing_and_conversion() {
    for phase in ["uncommitted", "committed"] {
        let f = Fixture::new();
        let apply;
        let pending;
        {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            app_scope(&mut store);
            let h = drain(
                &mut store,
                &private,
                &proof,
                &[arrival(1, &pin("g4-pending", "", "V", 100))],
            );
            claim_tests::settle_empty(&mut store, &h, &private);
            apply = scope_request(&mut store, phi_core::pins::Scope::Profile, 242);
            pending = store.inspect_pin_scope(store.token()).unwrap();
        }
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "data::tests::sync_tests::pin_tests::publication_tests::scope_tests::accept_g4::g4_pending_landing_exit_child",
                "--nocapture",
            ])
            .env("PHI_G4_PENDING_DIR", &f.dir)
            .env("PHI_G4_PENDING_PHASE", phase)
            .output()
            .unwrap();
        assert_eq!(
            child.status.code(),
            Some(if phase == "uncommitted" { 83 } else { 84 }),
            "{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        let committed = phase == "committed";
        if !committed {
            assert_eq!(
                f.scan().digest().as_slice(),
                fs::read(f.dir.join("g4-before.digest")).unwrap()
            );
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        // The pending choice survives either way; the actual scope and Pin
        // rows are unchanged and the input is held raw only if committed.
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), pending);
        assert!(title_count(&store, "g4-pending") > 0);
        assert_eq!(rank_of(&store), "V");
        assert_eq!(held_count(&store), i64::from(committed));
        assert_eq!(title_count(&store, "g4-held"), 0);
        let marker = store.sync_state(store.token()).unwrap().unwrap().marker;
        assert_eq!(
            marker.as_deref() == Some(b"g4-pending-landing".as_slice()),
            committed,
            "{phase}"
        );
        let private = DevicePrivateKey::from_bytes(&[101; 32]).unwrap();
        let proof = fresh(&mut store, &private);
        if !committed {
            let h = begin(&mut store, &private, &proof);
            finish(&mut store, &h, &private, &pending_page()).unwrap();
        }
        assert_eq!(rank_of(&store), "V");
        assert_eq!(held_count(&store), 1);
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(result, Outcome::Changed(_)), "{phase}: {result:?}");
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!(state.actual, phi_core::pins::Scope::Profile);
        assert!(state.pending.is_none());
        // The next ordinary page lands the held input under the stable scope.
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"g4-after-apply", false, &[]),
        )
        .unwrap();
        assert_eq!(held_count(&store), 0);
        assert_eq!(title_count(&store, "g4-held"), 1);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), before);
    }
}
