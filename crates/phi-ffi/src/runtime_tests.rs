use super::*;
use crate::{phi_core_buffer_free_v1, phi_core_secret_buffer_free_v1};
use joined_account::{DEVICE_KEY, NATIVE_PROFILE, PROFILE};
use phi_runtime::host::{schema as pb, wire::Message};
use std::{
    fs,
    path::PathBuf,
    ptr, slice,
    sync::atomic::{AtomicU64, Ordering},
};

/// The joined account of the runtime's unlock tests.
#[path = "../../phi-runtime/src/test_support/joined_account.rs"]
mod joined_account;
/// The service model of the Store's replica witnesses, for the commands of
/// the sync protocol that a pairing sends.
#[allow(dead_code)]
#[path = "../../phi-store/src/data_sync_replica_service_model.rs"]
mod sync_service;

static NEXT: AtomicU64 = AtomicU64::new(0);
const WAIT_MS: u32 = 120_000;

struct Account(PathBuf);
impl Account {
    fn new() -> Self {
        let path = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "phi-ffi-runtime-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn request(&self, no_legacy_source: bool) -> Vec<u8> {
        pb::OpenRequest {
            backend_identity: "backend".into(),
            account_storage_id: "account".into(),
            control_directory: self.0.to_str().unwrap().into(),
            data_file: "data.sqlite".into(),
            no_legacy_source,
            migration: false,
            start_over_requests: false,
            guest: false,
        }
        .encode()
    }
}
impl Drop for Account {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Copy a returned buffer and free it through the library, as a host must.
fn take(mut buffer: PhiBuffer) -> Vec<u8> {
    let bytes = if buffer.data.is_null() {
        Vec::new()
    } else {
        // SAFETY: a non-null descriptor from this library names `len` bytes.
        unsafe { slice::from_raw_parts(buffer.data, buffer.len) }.to_vec()
    };
    // SAFETY: the unmodified descriptor of this library, with no reader left.
    unsafe { phi_core_buffer_free_v1(&mut buffer) };
    assert!(buffer.data.is_null() && buffer.len == 0);
    bytes
}

fn open(request: &[u8]) -> u64 {
    let mut handle = 0;
    // SAFETY: a live byte slice and writable storage for the handle.
    let status = unsafe { phi_core_open_v1(request.as_ptr(), request.len(), &mut handle) };
    assert_eq!(status, OK);
    assert_ne!(handle, 0);
    handle
}

fn submit(handle: u64, submission: &pb::Submission) -> Result<u64, u32> {
    let bytes = submission.encode();
    let mut ticket = 0;
    // SAFETY: a live byte slice and writable storage for the ticket.
    match unsafe { phi_core_submit_v1(handle, bytes.as_ptr(), bytes.len(), &mut ticket) } {
        OK => Ok(ticket),
        status => Err(status),
    }
}

/// The next event that is not replaceable progress. The native list that a
/// mount asks for as its first effect is left unanswered, as by a host whose
/// list is not loaded yet.
fn next(handle: u64) -> pb::EventKind {
    loop {
        let mut out = PhiBuffer::default();
        // SAFETY: `out` is an exclusive zero descriptor.
        assert_eq!(unsafe { phi_core_poll_v1(handle, WAIT_MS, &mut out) }, OK);
        let bytes = take(out);
        assert!(!bytes.is_empty(), "no event arrived");
        match pb::Event::decode(&bytes).unwrap().kind.unwrap() {
            pb::EventKind::Verification(_) | pb::EventKind::Closing(_) => {}
            pb::EventKind::Effect(effect) if is_mount_list(&effect) => {}
            kind => return kind,
        }
    }
}

/// The native list that a mount asks for as its first effect (ABI 1.34).
fn is_mount_list(effect: &pb::Effect) -> bool {
    effect.token.as_ref().is_some_and(|token| token.serial == 1)
        && matches!(effect.kind, Some(pb::EffectKind::ObserveProfiles(_)))
}

fn join(handle: u64) -> pb::JoinResult {
    let mut out = PhiBuffer::default();
    // SAFETY: `out` is an exclusive zero descriptor.
    let status = unsafe { phi_core_join_close_v1(handle, WAIT_MS, &mut out) };
    assert_eq!(status, OK);
    let bytes = take(out);
    assert!(!bytes.is_empty(), "the worker did not end");
    pb::JoinResult::decode(&bytes).unwrap()
}

fn receipt_query(operation: u8) -> pb::Submission {
    pb::Submission {
        work: Some(pb::SubmissionWork::Receipt(Box::new(pb::ReceiptQuery {
            operation: vec![operation; 16],
        }))),
    }
}

#[test]
fn the_abi_mounts_an_account_runs_work_and_closes_it() {
    let mut out = PhiBuffer::default();
    // SAFETY: `out` is an exclusive zero descriptor.
    assert_eq!(unsafe { phi_core_info_v1(&mut out) }, OK);
    let info = pb::CoreInfo::decode(&take(out)).unwrap();
    assert_eq!(
        (info.abi_major, info.abi_minor, info.host_schema),
        (1, 73, 1)
    );

    let account = Account::new();
    let handle = open(&account.request(true));
    let store = match next(handle) {
        pb::EventKind::MountReady(ready) => {
            assert_eq!((ready.store.len(), ready.revision), (16, 0));
            ready.store
        }
        other => panic!("{other:?}"),
    };

    let first = submit(handle, &receipt_query(1)).unwrap();
    let second = submit(
        handle,
        &pb::Submission {
            work: Some(pb::SubmissionWork::Execute(Box::new(pb::ExecuteCommand {
                operation: vec![1; 16],
                store,
                expected_revision: None,
                command: Some(pb::Command {
                    kind: Some(pb::CommandKind::SetDefaultSpace(Box::new(
                        pb::SetDefaultSpace {
                            space: "missing".into(),
                        },
                    ))),
                }),
            }))),
        },
    )
    .unwrap();
    let third = submit(handle, &receipt_query(1)).unwrap();
    let completed = |expected: u64| match next(handle) {
        pb::EventKind::Completed(completed) if completed.ticket == expected => {
            completed.result.unwrap()
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(
        completed(first),
        pb::CompletedResult::Receipt(Box::default())
    );
    let outcome = match completed(second) {
        pb::CompletedResult::Outcome(outcome) => *outcome,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        completed(third),
        pb::CompletedResult::Receipt(Box::new(pb::Receipt {
            outcome: Some(outcome),
        }))
    );

    // A ticket that names nothing cancels nothing, and an idle poll returns
    // at once without a buffer.
    let mut cancelled = 7;
    // SAFETY: writable storage for the answer.
    let status = unsafe { phi_core_cancel_v1(handle, 99, &mut cancelled) };
    assert_eq!((status, cancelled), (OK, 0));
    let mut out = PhiBuffer::default();
    // SAFETY: `out` is an exclusive zero descriptor.
    assert_eq!(unsafe { phi_core_poll_v1(handle, 0, &mut out) }, OK);
    assert!(out.data.is_null() && out.len == 0);
    assert_eq!(phi_core_cancel_mount_v1(handle), OK);

    assert_eq!(phi_core_begin_close_v1(handle, 0), OK);
    assert_eq!(submit(handle, &receipt_query(2)), Err(RETIRED));
    let joined = join(handle);
    assert_eq!(joined.report, pb::CloseReport::Clean);
    assert_eq!(
        joined.undelivered,
        vec![pb::Event {
            kind: Some(pb::EventKind::Closed(Box::new(pb::Closed {
                report: pb::CloseReport::Clean,
                error: None,
            }))),
        }]
    );

    // The joined handle, zero and a forged handle are dead for every call.
    for stale in [handle, 0, u64::MAX] {
        assert_eq!(submit(stale, &receipt_query(1)), Err(INVALID_HANDLE));
        let mut out = PhiBuffer::default();
        // SAFETY: `out` is an exclusive zero descriptor; errors leave it zero.
        unsafe {
            assert_eq!(phi_core_poll_v1(stale, 0, &mut out), INVALID_HANDLE);
            assert_eq!(phi_core_join_close_v1(stale, 0, &mut out), INVALID_HANDLE);
            assert_eq!(
                phi_core_cancel_v1(stale, first, &mut cancelled),
                INVALID_HANDLE
            );
        }
        assert!(out.data.is_null() && out.len == 0);
        assert_eq!(phi_core_cancel_mount_v1(stale), INVALID_HANDLE);
        assert_eq!(phi_core_begin_close_v1(stale, 0), INVALID_HANDLE);
    }
}

#[test]
fn a_mount_that_is_not_admitted_reports_why_through_the_abi() {
    let account = Account::new();
    let handle = open(&account.request(false));
    match next(handle) {
        pb::EventKind::MountUnavailable(unavailable) => {
            assert_eq!(unavailable.failure, pb::MountFailure::NotActivated);
            assert_eq!(unavailable.store, None);
        }
        other => panic!("{other:?}"),
    }
    match next(handle) {
        pb::EventKind::Closed(closed) => {
            assert_eq!(closed.report, pb::CloseReport::NotMounted)
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(submit(handle, &receipt_query(1)), Err(RETIRED));
    assert_eq!(
        join(handle),
        pb::JoinResult {
            report: pb::CloseReport::NotMounted,
            undelivered: vec![],
        }
    );
    assert!(!account.0.join("control.sqlite").exists());
}

#[test]
fn arguments_are_checked_before_anything_is_read_or_written() {
    let account = Account::new();
    let request = account.request(true);
    let mut handle = 0;
    let mut ticket = 0;
    // A descriptor that is not zero is refused before it is touched.
    let mut occupied = PhiBuffer {
        data: ptr::NonNull::dangling().as_ptr(),
        len: 1,
    };
    let relative = pb::OpenRequest {
        backend_identity: "backend".into(),
        account_storage_id: "account".into(),
        control_directory: "relative/path".into(),
        data_file: "data.sqlite".into(),
        no_legacy_source: true,
        migration: false,
        start_over_requests: false,
        guest: false,
    }
    .encode();
    let submission = receipt_query(1).encode();
    // SAFETY: every pointer is either null, a live slice or writable local
    // storage; each refused call returns before it reads or writes.
    unsafe {
        assert_eq!(phi_core_info_v1(ptr::null_mut()), INVALID_ARGUMENT);
        assert_eq!(phi_core_info_v1(&mut occupied), INVALID_ARGUMENT);

        // The planned IDs: the same argument rules, and only a command plans.
        let mut planned = PhiBuffer::default();
        assert_eq!(
            phi_core_planned_ids_v1(submission.as_ptr(), submission.len(), ptr::null_mut()),
            INVALID_ARGUMENT
        );
        assert_eq!(
            phi_core_planned_ids_v1(submission.as_ptr(), submission.len(), &mut occupied),
            INVALID_ARGUMENT
        );
        assert_eq!(
            phi_core_planned_ids_v1(ptr::null(), 1, &mut planned),
            INVALID_ARGUMENT
        );
        assert_eq!(
            phi_core_planned_ids_v1(submission.as_ptr(), MAX_MESSAGE_BYTES + 1, &mut planned),
            TOO_LARGE
        );
        assert_eq!(
            phi_core_planned_ids_v1([0x38, 0x01].as_ptr(), 2, &mut planned),
            INVALID_PAYLOAD
        );
        // A receipt query creates nothing to plan.
        assert_eq!(
            phi_core_planned_ids_v1(submission.as_ptr(), submission.len(), &mut planned),
            INVALID_ARGUMENT
        );
        assert!(planned.data.is_null() && planned.len == 0);

        // An effect answer: the message is checked before the handle.
        let answer = pb::EffectCompletion {
            token: Some(pb::EffectToken {
                mount: 1,
                serial: 1,
            }),
            result: Some(pb::EffectCompletionResult::SpaceHidden(Box::new(
                pb::SpaceHidden {
                    outcome: pb::SpaceHideOutcome::Hidden,
                },
            ))),
        }
        .encode();
        assert_eq!(
            phi_core_complete_effect_v1(0, ptr::null(), 1),
            INVALID_ARGUMENT
        );
        assert_eq!(
            phi_core_complete_effect_v1(0, answer.as_ptr(), MAX_MESSAGE_BYTES + 1),
            TOO_LARGE
        );
        assert_eq!(
            phi_core_complete_effect_v1(0, [0x38, 0x01].as_ptr(), 2),
            INVALID_PAYLOAD
        );
        // An empty message names no effect.
        assert_eq!(
            phi_core_complete_effect_v1(0, ptr::null(), 0),
            INVALID_ARGUMENT
        );
        // Zero is never a handle.
        assert_eq!(
            phi_core_complete_effect_v1(0, answer.as_ptr(), answer.len()),
            INVALID_HANDLE
        );

        // The secret answer: the key and the token are checked before the
        // handle. A key is 32 bytes and a token has a mount and a serial.
        let key = [7u8; 32];
        assert_eq!(
            phi_core_complete_effect_secret_v1(0, 1, 1, ptr::null(), 32),
            INVALID_ARGUMENT
        );
        assert_eq!(
            phi_core_complete_effect_secret_v1(0, 1, 1, ptr::null(), 0),
            INVALID_ARGUMENT
        );
        for len in [0, 31] {
            assert_eq!(
                phi_core_complete_effect_secret_v1(0, 1, 1, key.as_ptr(), len),
                INVALID_ARGUMENT
            );
        }
        let long = [7u8; 33];
        assert_eq!(
            phi_core_complete_effect_secret_v1(0, 1, 1, long.as_ptr(), long.len()),
            INVALID_ARGUMENT
        );
        assert_eq!(
            phi_core_complete_effect_secret_v1(0, 0, 1, key.as_ptr(), key.len()),
            INVALID_ARGUMENT
        );
        assert_eq!(
            phi_core_complete_effect_secret_v1(0, 1, 0, key.as_ptr(), key.len()),
            INVALID_ARGUMENT
        );
        assert_eq!(
            phi_core_complete_effect_secret_v1(0, 1, 1, key.as_ptr(), key.len()),
            INVALID_HANDLE
        );

        assert_eq!(
            phi_core_open_v1(ptr::null(), 1, &mut handle),
            INVALID_ARGUMENT
        );
        assert_eq!(
            phi_core_open_v1(request.as_ptr(), request.len(), ptr::null_mut()),
            INVALID_ARGUMENT
        );
        assert_eq!(
            phi_core_open_v1(request.as_ptr(), MAX_MESSAGE_BYTES + 1, &mut handle),
            TOO_LARGE
        );
        assert_eq!(
            // Field 2047, which no message of the host schema has.
            phi_core_open_v1([0xF8, 0x7F, 0x01].as_ptr(), 3, &mut handle),
            INVALID_PAYLOAD
        );
        assert_eq!(
            phi_core_open_v1(relative.as_ptr(), relative.len(), &mut handle),
            INVALID_ARGUMENT
        );
        // An empty message has no identity: valid bytes, invalid content.
        assert_eq!(
            phi_core_open_v1(ptr::null(), 0, &mut handle),
            INVALID_ARGUMENT
        );
        assert_eq!(handle, 0);

        assert_eq!(
            phi_core_submit_v1(0, submission.as_ptr(), submission.len(), ptr::null_mut()),
            INVALID_ARGUMENT
        );
        assert_eq!(
            phi_core_submit_v1(0, ptr::null(), 1, &mut ticket),
            INVALID_ARGUMENT
        );
        assert_eq!(
            phi_core_submit_v1(0, submission.as_ptr(), MAX_MESSAGE_BYTES + 1, &mut ticket),
            TOO_LARGE
        );
        assert_eq!(
            phi_core_submit_v1(0, [0x38, 0x01].as_ptr(), 2, &mut ticket),
            INVALID_PAYLOAD
        );
        // An unset oneof is refused, never defaulted to some work.
        assert_eq!(
            phi_core_submit_v1(0, ptr::null(), 0, &mut ticket),
            INVALID_ARGUMENT
        );
        assert_eq!(ticket, 0);

        assert_eq!(phi_core_poll_v1(0, 0, ptr::null_mut()), INVALID_ARGUMENT);
        assert_eq!(phi_core_poll_v1(0, 0, &mut occupied), INVALID_ARGUMENT);
        assert_eq!(
            phi_core_join_close_v1(0, 0, ptr::null_mut()),
            INVALID_ARGUMENT
        );
        assert_eq!(
            phi_core_join_close_v1(0, 0, &mut occupied),
            INVALID_ARGUMENT
        );
        assert_eq!(phi_core_cancel_v1(0, 1, ptr::null_mut()), INVALID_ARGUMENT);
    }
    assert!(!account.0.join("control.sqlite").exists());
}

#[test]
fn the_planned_ids_of_a_submission_need_no_mount() {
    let reference = |name: &str| {
        fs::read(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../compatibility/host/v1")
                .join(format!("{name}.bin")),
        )
        .unwrap()
    };
    let planned = |bytes: &[u8]| {
        let mut out = PhiBuffer::default();
        // SAFETY: a live slice and an exclusive zero descriptor.
        let status = unsafe { phi_core_planned_ids_v1(bytes.as_ptr(), bytes.len(), &mut out) };
        assert_eq!(status, OK);
        pb::PlannedIds::decode(&take(out)).unwrap().kind
    };
    let store = phi_core::ids::StoreId::from_bytes([2; 16]);
    let operation = phi_core::ids::OperationId::from_bytes([0x11; 16]);
    assert_eq!(
        planned(&reference("submission_create_space")),
        Some(pb::PlannedIdsKind::SpaceCreated(Box::new(
            pb::SpaceCreated {
                id: phi_core::ids::generate_local_space_id(store, operation, 0)
                    .as_str()
                    .to_owned(),
                root: phi_core::ids::generate_local_tab_id(store, operation, 0)
                    .as_str()
                    .to_owned(),
            }
        )))
    );
    // A command that creates nothing answers the empty message: OK and no bytes.
    assert_eq!(planned(&reference("submission_edit_setting_boolean")), None);
}

#[test]
fn a_space_is_deleted_through_the_abi_with_two_effects() {
    let reference = |name: &str| {
        let bytes = fs::read(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../compatibility/host/v1")
                .join(format!("{name}.bin")),
        )
        .unwrap();
        pb::Submission::decode(&bytes).unwrap()
    };
    let account = Account::new();
    let handle = open(&account.request(true));
    let store = match next(handle) {
        pb::EventKind::MountReady(ready) => ready.store,
        other => panic!("{other:?}"),
    };
    // The reference submissions, sent to this store.
    let command = |name: &str, change: &dyn Fn(&mut pb::Command)| {
        let mut submission = reference(name);
        let Some(pb::SubmissionWork::Execute(execute)) = &mut submission.work else {
            panic!("{name}")
        };
        execute.store = store.clone();
        change(execute.command.as_mut().unwrap());
        submission
    };
    let outcome = |submission: &pb::Submission| {
        let ticket = submit(handle, submission).unwrap();
        loop {
            match next(handle) {
                pb::EventKind::Changed(_) => {}
                pb::EventKind::Completed(completed) if completed.ticket == ticket => {
                    match completed.result.unwrap() {
                        pb::CompletedResult::Outcome(outcome) => return outcome.kind.unwrap(),
                        other => panic!("{other:?}"),
                    }
                }
                other => panic!("{other:?}"),
            }
        }
    };
    assert_eq!(
        outcome(&command(
            "submission_initialize_account_preferences",
            &|_| {}
        )),
        pb::OutcomeKind::Changed(Box::default())
    );
    let created = outcome(&command("submission_create_space", &|command| {
        let Some(pb::CommandKind::CreateSpace(create)) = &mut command.kind else {
            panic!()
        };
        create.profile = "Default".into();
    }));
    let pb::OutcomeKind::SpaceCreated(work) = created else {
        panic!("{created:?}")
    };

    let complete = |completion: &pb::EffectCompletion| {
        let bytes = completion.encode();
        // SAFETY: a live slice.
        unsafe { phi_core_complete_effect_v1(handle, bytes.as_ptr(), bytes.len()) }
    };
    let ticket = submit(
        handle,
        &pb::Submission {
            work: Some(pb::SubmissionWork::DeleteSpace(Box::new(pb::DeleteSpace {
                operation: vec![0x40; 16],
                store: store.clone(),
                space: work.id.clone(),
            }))),
        },
    )
    .unwrap();
    let observe = match next(handle) {
        pb::EventKind::Effect(effect) => {
            assert_eq!(
                effect.kind,
                Some(pb::EffectKind::ObserveSpace(Box::new(pb::ObserveSpace {
                    space: work.id.clone(),
                })))
            );
            effect.token.unwrap()
        }
        other => panic!("{other:?}"),
    };
    let present = pb::EffectCompletion {
        token: Some(observe.clone()),
        result: Some(pb::EffectCompletionResult::SpaceObserved(Box::new(
            pb::SpaceObserved {
                kind: Some(pb::SpaceObservedKind::Present(Box::new(pb::SpacePresent {
                    space: work.id.clone(),
                    importing: false,
                }))),
            },
        ))),
    };
    let hidden = |token: &pb::EffectToken| pb::EffectCompletion {
        token: Some(token.clone()),
        result: Some(pb::EffectCompletionResult::SpaceHidden(Box::new(
            pb::SpaceHidden {
                outcome: pb::SpaceHideOutcome::Hidden,
            },
        ))),
    };
    // An answer of another kind leaves the effect waiting; a token of another
    // mount names nothing. A key answers no effect of a deletion.
    assert_eq!(complete(&hidden(&observe)), INVALID_ARGUMENT);
    let key = [7u8; 32];
    // SAFETY: a live array of 32 bytes.
    let secret = |mount: u64, serial: u64| unsafe {
        phi_core_complete_effect_secret_v1(handle, mount, serial, key.as_ptr(), key.len())
    };
    assert_eq!(secret(observe.mount, observe.serial), INVALID_ARGUMENT);
    assert_eq!(secret(observe.mount + 1, observe.serial), UNKNOWN_EFFECT);
    assert_eq!(secret(observe.mount, observe.serial + 1), UNKNOWN_EFFECT);
    let mut foreign = present.clone();
    foreign.token.as_mut().unwrap().mount += 1;
    assert_eq!(complete(&foreign), UNKNOWN_EFFECT);
    assert_eq!(complete(&present), OK);
    assert_eq!(complete(&present), UNKNOWN_EFFECT);

    let hide = loop {
        match next(handle) {
            pb::EventKind::Changed(_) => {}
            pb::EventKind::Effect(effect) => {
                assert_eq!(
                    effect.kind,
                    Some(pb::EffectKind::HideSpace(Box::new(pb::HideSpace {
                        operation: vec![0x40; 16],
                        space: work.id.clone(),
                        profile: "Default".into(),
                        lookup: false,
                    })))
                );
                break effect.token.unwrap();
            }
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(complete(&hidden(&hide)), OK);
    let mut announced = None;
    let deletion = loop {
        match next(handle) {
            pb::EventKind::Changed(changed) => announced = Some(changed.revision),
            pb::EventKind::Completed(completed) if completed.ticket == ticket => {
                match completed.result.unwrap() {
                    pb::CompletedResult::SpaceDeletion(deletion) => break *deletion,
                    other => panic!("{other:?}"),
                }
            }
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(deletion.state, pb::SpaceDeletionState::Deleted);
    assert!(deletion.revision.is_some() && deletion.revision == announced);

    assert_eq!(phi_core_begin_close_v1(handle, 0), OK);
    assert_eq!(join(handle).report, pb::CloseReport::Clean);
    // The handle is dead for an answer as well.
    assert_eq!(complete(&hidden(&hide)), INVALID_HANDLE);
}

fn unlock_sync(store: &[u8]) -> pb::Submission {
    pb::Submission {
        work: Some(pb::SubmissionWork::UnlockSync(Box::new(pb::UnlockSync {
            store: store.to_vec(),
        }))),
    }
}

thread_local! {
    /// The view revision that a change without a family told last, on the
    /// thread of one test.
    static TOLD: std::cell::Cell<i64> = const { std::cell::Cell::new(0) };
    /// The path of the invalidation stream that the core asked to open
    /// last, on the thread of one test. These hosts leave the stream alone.
    static STREAM: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// The next event that is neither a status of the unlock, nor a change that
/// names no family, nor the open of the invalidation stream, nor hints for
/// Chromium. Statuses are
/// recorded, such a revision is kept, and the open's path is kept: the host
/// leaves the stream alone.
fn ordered(handle: u64, statuses: &mut Vec<pb::SyncStatus>) -> pb::EventKind {
    loop {
        match next(handle) {
            pb::EventKind::Sync(changed) => statuses.push(changed.status),
            pb::EventKind::Changed(changed) if changed.families.is_empty() => {
                TOLD.set(changed.revision);
            }
            // Hints for Chromium: a catch-up after a request for a round.
            pb::EventKind::ChromiumInvalidation(_) => {}
            // ABI 1.39: the Chromium passphrases that a host may hold
            // changed; this host holds none.
            pb::EventKind::ChromiumKeysChanged(_) => {}
            // ABI 1.40: the reduced status, which this host does not show.
            pb::EventKind::SyncReport(_) => {}
            pb::EventKind::Effect(effect)
                if matches!(effect.kind, Some(pb::EffectKind::OpenInvalidationStream(_))) =>
            {
                if let Some(pb::EffectKind::OpenInvalidationStream(open)) = effect.kind {
                    STREAM.set(Some(open.path));
                }
            }
            kind => return kind,
        }
    }
}

#[test]
fn a_joined_account_unlocks_through_the_abi_and_the_key_enters_by_the_secret_call() {
    // An account with its first rows that joined sync.
    let account = Account::new();
    let handle = open(&account.request(true));
    let store = match next(handle) {
        pb::EventKind::MountReady(ready) => ready.store,
        other => panic!("{other:?}"),
    };
    // Before the join there is nothing to unlock.
    let ticket = submit(handle, &unlock_sync(&store)).unwrap();
    match next(handle) {
        pb::EventKind::Completed(completed) => assert_eq!(
            (completed.ticket, completed.result),
            (
                ticket,
                Some(pb::CompletedResult::SyncUnlock(Box::new(pb::SyncUnlock {
                    start: pb::SyncUnlockStart::NotEnrolled,
                })))
            )
        ),
        other => panic!("{other:?}"),
    }
    // A request for a round is not kept either: no unlock is ready. A
    // request that does not say why the host asks is refused at the call.
    let request_sync = |demand: pb::SyncDemand| pb::Submission {
        work: Some(pb::SubmissionWork::RequestSync(Box::new(pb::RequestSync {
            store: store.clone(),
            demand,
        }))),
    };
    assert_eq!(
        submit(handle, &request_sync(pb::SyncDemand::Unspecified)),
        Err(INVALID_ARGUMENT)
    );
    let ticket = submit(handle, &request_sync(pb::SyncDemand::User)).unwrap();
    match next(handle) {
        pb::EventKind::Completed(completed) => assert_eq!(
            (completed.ticket, completed.result),
            (
                ticket,
                Some(pb::CompletedResult::SyncRequested(Box::new(
                    pb::SyncRequested {
                        outcome: pb::SyncRequestOutcome::NotReady,
                    }
                )))
            )
        ),
        other => panic!("{other:?}"),
    }
    let mut initialize = pb::Submission::decode(
        &fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../compatibility/host/v1/submission_initialize_account_preferences.bin"),
        )
        .unwrap(),
    )
    .unwrap();
    let Some(pb::SubmissionWork::Execute(execute)) = &mut initialize.work else {
        panic!()
    };
    execute.store = store;
    // The joined account of the support file has one Profile.
    let Some(pb::CommandKind::InitializeAccount(first)) =
        &mut execute.command.as_mut().unwrap().kind
    else {
        panic!()
    };
    first.profiles.truncate(1);
    let ticket = submit(handle, &initialize).unwrap();
    loop {
        match next(handle) {
            pb::EventKind::Changed(_) => {}
            pb::EventKind::Completed(completed) if completed.ticket == ticket => break,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(phi_core_begin_close_v1(handle, 0), OK);
    assert_eq!(join(handle).report, pb::CloseReport::Clean);
    let joined = joined_account::join_as(
        &account.0,
        &phi_store::control::Identity::new("backend".into(), "account".into()).unwrap(),
        DEVICE_KEY,
    );

    let handle = open(&account.request(false));
    let store = match next(handle) {
        pb::EventKind::MountReady(ready) => ready.store,
        other => panic!("{other:?}"),
    };
    let mut statuses = Vec::new();
    let complete = |completion: &pb::EffectCompletion| {
        let bytes = completion.encode();
        // SAFETY: a live slice.
        unsafe { phi_core_complete_effect_v1(handle, bytes.as_ptr(), bytes.len()) }
    };
    let http = |token: &pb::EffectToken, kind: pb::HttpAnswerKind| pb::EffectCompletion {
        token: Some(token.clone()),
        result: Some(pb::EffectCompletionResult::Http(Box::new(pb::HttpAnswer {
            kind: Some(kind),
        }))),
    };
    let ok = |token: &pb::EffectToken, body: Vec<u8>| {
        http(
            token,
            pb::HttpAnswerKind::Response(Box::new(pb::HttpResponse {
                status: 200,
                body,
                date: Vec::new(),
                retry_after: Vec::new(),
            })),
        )
    };
    let request =
        |statuses: &mut Vec<pb::SyncStatus>, method: pb::HttpMethod, path: &str| match ordered(
            handle, statuses,
        ) {
            pb::EventKind::Effect(effect) => {
                assert_eq!(
                    effect.kind,
                    Some(pb::EffectKind::Http(Box::new(pb::HttpRequest {
                        method,
                        path: path.into(),
                        body: None,
                        content_type: pb::HttpContentType::Unspecified,
                    })))
                );
                effect.token.unwrap()
            }
            other => panic!("{other:?}"),
        };

    let ticket = submit(handle, &unlock_sync(&store)).unwrap();
    let key = match ordered(handle, &mut statuses) {
        pb::EventKind::Effect(effect) => {
            assert_eq!(
                effect.kind,
                Some(pb::EffectKind::ReadDeviceKey(Box::default()))
            );
            effect.token.unwrap()
        }
        other => panic!("{other:?}"),
    };
    match ordered(handle, &mut statuses) {
        pb::EventKind::Completed(completed) => assert_eq!(
            (completed.ticket, completed.result),
            (
                ticket,
                Some(pb::CompletedResult::SyncUnlock(Box::new(pb::SyncUnlock {
                    start: pb::SyncUnlockStart::Started,
                })))
            )
        ),
        other => panic!("{other:?}"),
    }
    // An HTTP answer does not answer the key effect, a key of another length
    // is no key, and both leave the effect waiting.
    assert_eq!(
        complete(&http(&key, pb::HttpAnswerKind::NoResponse(Box::default()))),
        INVALID_ARGUMENT
    );
    // SAFETY: live arrays of the given lengths.
    let secret = |token: &pb::EffectToken, bytes: &[u8]| unsafe {
        phi_core_complete_effect_secret_v1(
            handle,
            token.mount,
            token.serial,
            bytes.as_ptr(),
            bytes.len(),
        )
    };
    assert_eq!(secret(&key, &DEVICE_KEY[..31]), INVALID_ARGUMENT);
    assert_eq!(secret(&key, &DEVICE_KEY), OK);
    assert_eq!(secret(&key, &DEVICE_KEY), UNKNOWN_EFFECT);

    let list = request(&mut statuses, pb::HttpMethod::Get, "/keys/v1/devices");
    // A key does not answer a request, and a status that is no HTTP status
    // is refused before the effect is looked up.
    assert_eq!(secret(&list, &DEVICE_KEY), INVALID_ARGUMENT);
    for status in [0, 99, 600, 70_000] {
        assert_eq!(
            complete(&http(
                &list,
                pb::HttpAnswerKind::Response(Box::new(pb::HttpResponse {
                    status,
                    body: Vec::new(),
                    date: Vec::new(),
                    retry_after: Vec::new(),
                }))
            )),
            INVALID_ARGUMENT
        );
    }
    assert_eq!(complete(&ok(&list, joined.devices("active"))), OK);
    let envelope = request(
        &mut statuses,
        pb::HttpMethod::Get,
        &format!("/keys/v1/devices/{}/envelope", joined.device_id()),
    );
    assert_eq!(complete(&ok(&envelope, joined.device_envelope())), OK);
    let domain = request(&mut statuses, pb::HttpMethod::Get, "/keys/v1/domains/phi");
    assert_eq!(complete(&ok(&domain, joined.domain_key())), OK);
    // The keys are unlocked. The Profiles are resolved from the native list
    // and the account's Profile keys.
    let observe = |statuses: &mut Vec<pb::SyncStatus>| match ordered(handle, statuses) {
        pb::EventKind::Effect(effect) => {
            assert_eq!(
                effect.kind,
                Some(pb::EffectKind::ObserveProfiles(Box::default()))
            );
            effect.token.unwrap()
        }
        other => panic!("{other:?}"),
    };
    let listed = |token: &pb::EffectToken| pb::EffectCompletion {
        token: Some(token.clone()),
        result: Some(pb::EffectCompletionResult::Profiles(Box::new(
            pb::NativeProfileList {
                kind: Some(pb::NativeProfileListKind::Observed(Box::new(
                    pb::NativeProfiles {
                        profiles: vec![pb::NativeProfile {
                            id: NATIVE_PROFILE.0.into(),
                            name: NATIVE_PROFILE.1.into(),
                            device_only: false,
                        }],
                    },
                ))),
            },
        ))),
    };
    let reaches = |statuses: &mut Vec<pb::SyncStatus>, status: pb::SyncStatus| {
        while statuses.last() != Some(&status) {
            match next(handle) {
                pb::EventKind::Sync(changed) => statuses.push(changed.status),
                pb::EventKind::Changed(changed) if changed.families.is_empty() => {
                    TOLD.set(changed.revision);
                }
                // ABI 1.40: the reduced status, a replaceable slot that the
                // poll hands out whenever no ordered event waits; the
                // unlock's announcements compose it.
                pb::EventKind::SyncReport(_) => {}
                other => panic!("{other:?}"),
            }
        }
    };
    let list = observe(&mut statuses);
    // Nothing moves before the host answers, so the status is taken here.
    reaches(&mut statuses, pb::SyncStatus::Resolving);
    // Neither a key nor an answer of the service answers the list.
    assert_eq!(secret(&list, &DEVICE_KEY), INVALID_ARGUMENT);
    assert_eq!(
        complete(&http(&list, pb::HttpAnswerKind::NoResponse(Box::default()))),
        INVALID_ARGUMENT
    );
    assert_eq!(complete(&listed(&list)), OK);
    let list = observe(&mut statuses);
    assert_eq!(complete(&listed(&list)), OK);
    let registry = request(&mut statuses, pb::HttpMethod::Get, "/keys/v1/profiles");
    // A list does not answer a request.
    assert_eq!(complete(&listed(&registry)), INVALID_ARGUMENT);
    assert_eq!(complete(&ok(&registry, joined.profile_list())), OK);
    let profile = request(
        &mut statuses,
        pb::HttpMethod::Get,
        &format!("/keys/v1/profiles/{PROFILE}"),
    );
    assert_eq!(complete(&ok(&profile, joined.profile_key())), OK);
    // The startup is ready, and the default backfill begins with it: it asks
    // for the native Profile list. The status is handed out when no ordered
    // event waits, so it arrives before that list or right after it.
    let backfill = observe(&mut statuses);
    reaches(&mut statuses, pb::SyncStatus::Ready);
    // The steps of the startup told their revisions in changes that name no
    // family, through the same events.
    let told = TOLD.get();
    assert!(told > 0);
    assert_eq!(complete(&listed(&backfill)), OK);

    // The first round follows at once, through the same calls: the native
    // Profile list anew, then the pull as a command of the sync protocol.
    // The request and the page are those of the reviewed Mac client
    // (`compatibility/pairing-preview.json`, case `empty`).
    let reference: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../compatibility/pairing-preview.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let unhex = |value: &serde_json::Value| -> Vec<u8> {
        value
            .as_str()
            .unwrap()
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    };
    let case = &reference["cases"][0];
    assert_eq!(case["case"], "empty");
    // A round names the families that its steps changed (precise
    // announcements, 2026-11-22); a step that changed none tells its
    // revision alone, which `ordered` keeps as told.
    let changed = |statuses: &mut Vec<pb::SyncStatus>| match ordered(handle, statuses) {
        pb::EventKind::Changed(changed) => {
            assert!(!changed.families.is_empty());
            // A round's change follows what the startup told.
            assert!(changed.revision > told);
        }
        other => panic!("{other:?}"),
    };
    // Waits until a revision after `before` was told without a family.
    let told_after = |before: i64| {
        while TOLD.get() <= before {
            match next(handle) {
                pb::EventKind::Changed(changed) if changed.families.is_empty() => {
                    TOLD.set(changed.revision);
                }
                pb::EventKind::Sync(_) | pb::EventKind::SyncReport(_) => {}
                // The catch-up for Chromium that the startup's demand for a
                // round armed is routed when the Store's window of 250 ms on
                // the wall clock is over: here when the steps before took
                // longer than that (`ordered` passes over it as well).
                pb::EventKind::ChromiumInvalidation(_) => {}
                other => panic!("{other:?}"),
            }
        }
    };
    // The backfill reads the key of the account's Profile, whose envelope
    // has its flag, and is over. The first round begins beside it: its
    // native list arrives before that read or after it.
    let mut list = None;
    let mut read = false;
    while list.is_none() || !read {
        match ordered(handle, &mut statuses) {
            pb::EventKind::Effect(effect) => match effect.kind {
                Some(pb::EffectKind::ObserveProfiles(_)) => {
                    assert!(list.is_none());
                    list = effect.token;
                }
                Some(pb::EffectKind::Http(request)) => {
                    assert!(!read);
                    assert_eq!(
                        (request.method, request.path.as_str()),
                        (
                            pb::HttpMethod::Get,
                            format!("/keys/v1/profiles/{PROFILE}").as_str()
                        )
                    );
                    assert_eq!(
                        complete(&ok(&effect.token.unwrap(), joined.profile_key())),
                        OK
                    );
                    read = true;
                }
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    }
    let list = list.unwrap();
    assert_eq!(complete(&listed(&list)), OK);
    // With `Ready` the core asked to open the invalidation stream of this
    // device, which this host leaves alone.
    assert_eq!(
        STREAM.take(),
        Some(format!(
            "/sync/invalidations?client_id={}",
            joined.device_id()
        ))
    );
    // Admitting the first round initializes the roles of the account.
    changed(&mut statuses);
    let pull = match ordered(handle, &mut statuses) {
        pb::EventKind::Effect(effect) => {
            assert_eq!(
                effect.kind,
                Some(pb::EffectKind::Http(Box::new(pb::HttpRequest {
                    method: pb::HttpMethod::Post,
                    path: format!(
                        "/chromium-sync/phi/command/?client_id={}",
                        joined.device_id()
                    ),
                    body: Some(unhex(&case["requests"][0])),
                    content_type: pb::HttpContentType::OctetStream,
                })))
            );
            effect.token.unwrap()
        }
        other => panic!("{other:?}"),
    };
    let page = |date: Vec<String>| {
        http(
            &pull,
            pb::HttpAnswerKind::Response(Box::new(pb::HttpResponse {
                status: 200,
                body: unhex(&case["responses"][0]),
                date,
                retry_after: Vec::new(),
            })),
        )
    };
    // More header fields than the Store reads are no answer, and the pull
    // still waits. A list does not answer it either.
    assert_eq!(complete(&page(vec![String::new(); 129])), INVALID_ARGUMENT);
    assert_eq!(complete(&listed(&pull)), INVALID_ARGUMENT);
    assert_eq!(
        complete(&page(vec!["Tue, 14 Nov 2023 22:13:20 GMT".into()])),
        OK
    );
    // The page landed and brought nothing: the host is told the revision
    // alone, and the publication follows through the same effect. The first
    // commit is the account's settings, as raw bytes again.
    let landed = TOLD.get();
    assert_eq!(complete(&page(Vec::new())), UNKNOWN_EFFECT);
    let commit = match ordered(handle, &mut statuses) {
        pb::EventKind::Effect(effect) => {
            let Some(pb::EffectKind::Http(request)) = effect.kind else {
                panic!("{:?}", effect.kind)
            };
            assert_eq!(request.method, pb::HttpMethod::Post);
            assert_eq!(request.content_type, pb::HttpContentType::OctetStream);
            assert_eq!(
                request.path,
                format!(
                    "/chromium-sync/phi/command/?client_id={}",
                    joined.device_id()
                )
            );
            let sent = phi_core::wire::commits::Request::restore(&request.body.unwrap()).unwrap();
            let [entry] = sent.entries() else {
                panic!("{:?}", sent.entries())
            };
            assert_eq!(entry.kind, phi_core::wire::commits::Kind::Settings);
            effect.token.unwrap()
        }
        other => panic!("{other:?}"),
    };
    assert!(TOLD.get() > landed);
    // Nothing comes back for it: the round is over. It prepared the commit
    // after its last announcement, and its end announces that: the
    // preparation changed no family, so the revision alone.
    let prepared = TOLD.get();
    assert_eq!(
        complete(&http(
            &commit,
            pb::HttpAnswerKind::NoResponse(Box::default())
        )),
        OK
    );
    told_after(prepared);
    assert_eq!(
        statuses,
        [
            pb::SyncStatus::Unlocking,
            pb::SyncStatus::Resolving,
            pb::SyncStatus::Ready
        ]
    );

    assert_eq!(phi_core_begin_close_v1(handle, 0), OK);
    let closed = join(handle);
    assert_eq!(closed.report, pb::CloseReport::Clean);
    // The report of the round that got no answer was not polled: it comes
    // before `Closed`, which is last (2026-12-11).
    assert!(
        matches!(
            closed.undelivered.as_slice(),
            [
                pb::Event {
                    kind: Some(pb::EventKind::SyncReport(_))
                },
                pb::Event {
                    kind: Some(pb::EventKind::Closed(_))
                },
            ]
        ),
        "{:?}",
        closed.undelivered
    );
    assert_eq!(secret(&key, &DEVICE_KEY), INVALID_HANDLE);
    // No file of the account holds the key.
    for entry in fs::read_dir(&account.0).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            let bytes = fs::read(&path).unwrap();
            assert!(
                !bytes
                    .windows(DEVICE_KEY.len())
                    .any(|window| window == DEVICE_KEY),
                "{path:?}"
            );
        }
    }
}

/// Takes the secret of a ticket, copies it and frees it through the library,
/// as a host must. `None` when no secret waits.
fn take_secret(handle: u64, ticket: u64) -> Result<Option<Vec<u8>>, u32> {
    let mut out = PhiSecretBuffer::default();
    // SAFETY: `out` is an exclusive zero descriptor.
    match unsafe { phi_core_take_secret_v1(handle, ticket, &mut out) } {
        OK => {}
        status => {
            assert!(out.data.is_null() && out.len == 0);
            return Err(status);
        }
    }
    if out.data.is_null() {
        assert_eq!(out.len, 0);
        return Ok(None);
    }
    // SAFETY: a non-null descriptor from this library names `len` bytes.
    let bytes = unsafe { slice::from_raw_parts(out.data, out.len) }.to_vec();
    // SAFETY: the unmodified descriptor of this library, with no reader left.
    unsafe { phi_core_secret_buffer_free_v1(&mut out) };
    assert!(out.data.is_null() && out.len == 0);
    // A zero descriptor and null are no-ops.
    // SAFETY: a zero descriptor, then null.
    unsafe {
        phi_core_secret_buffer_free_v1(&mut out);
        phi_core_secret_buffer_free_v1(ptr::null_mut());
    }
    Ok(Some(bytes))
}

fn submit_secret(handle: u64, submission: &pb::Submission, secret: &[u8]) -> Result<u64, u32> {
    let bytes = submission.encode();
    let mut ticket = 0;
    // SAFETY: live byte slices and writable storage for the ticket.
    match unsafe {
        phi_core_submit_secret_v1(
            handle,
            bytes.as_ptr(),
            bytes.len(),
            secret.as_ptr(),
            secret.len(),
            &mut ticket,
        )
    } {
        OK => Ok(ticket),
        status => {
            assert_eq!(ticket, 0);
            Err(status)
        }
    }
}

#[test]
fn the_keys_of_a_new_account_are_created_through_the_abi_and_the_code_crosses_by_the_secret_calls()
{
    let account = Account::new();
    let handle = open(&account.request(true));
    let store = match next(handle) {
        pb::EventKind::MountReady(ready) => ready.store,
        other => panic!("{other:?}"),
    };
    let create_keys = pb::Submission {
        work: Some(pb::SubmissionWork::CreateAccountKeys(Box::new(
            pb::CreateAccountKeys {
                store: store.clone(),
            },
        ))),
    };
    let confirm = pb::Submission {
        work: Some(pb::SubmissionWork::ConfirmRecovery(Box::new(
            pb::ConfirmRecovery {
                store: store.clone(),
            },
        ))),
    };
    let complete = |completion: &pb::EffectCompletion| {
        let bytes = completion.encode();
        // SAFETY: a live slice.
        unsafe { phi_core_complete_effect_v1(handle, bytes.as_ptr(), bytes.len()) }
    };
    let answer = |token: &pb::EffectToken, status: u32, body: &[u8]| {
        complete(&pb::EffectCompletion {
            token: Some(token.clone()),
            result: Some(pb::EffectCompletionResult::Http(Box::new(pb::HttpAnswer {
                kind: Some(pb::HttpAnswerKind::Response(Box::new(pb::HttpResponse {
                    status,
                    body: body.to_vec(),
                    date: Vec::new(),
                    retry_after: Vec::new(),
                }))),
            }))),
        })
    };
    let key = [111u8; 32];
    // SAFETY: a live array of 32 bytes.
    let give_key = |token: &pb::EffectToken| unsafe {
        phi_core_complete_effect_secret_v1(
            handle,
            token.mount,
            token.serial,
            key.as_ptr(),
            key.len(),
        )
    };
    let effect = || loop {
        match next(handle) {
            pb::EventKind::Changed(_) => {}
            pb::EventKind::Effect(effect) => return (effect.token.unwrap(), effect.kind.unwrap()),
            other => panic!("{other:?}"),
        }
    };
    let completed = |ticket: u64| loop {
        match next(handle) {
            pb::EventKind::Changed(_) => {}
            pb::EventKind::Completed(completed) => {
                assert_eq!(completed.ticket, ticket);
                return completed.result.unwrap();
            }
            other => panic!("{other:?}"),
        }
    };
    let account_keys = |state: pb::AccountKeysState| {
        pb::CompletedResult::AccountKeys(Box::new(pb::AccountKeys { state }))
    };
    let recovery = |outcome: pb::RecoveryOutcome| {
        pb::CompletedResult::Recovery(Box::new(pb::RecoveryConfirmation { outcome }))
    };
    let read_account = pb::EffectKind::Http(Box::new(pb::HttpRequest {
        method: pb::HttpMethod::Get,
        path: "/keys/v1/account".into(),
        body: None,
        content_type: pb::HttpContentType::Unspecified,
    }));

    // The confirmation is no work without its code, and only it takes one.
    assert_eq!(submit(handle, &confirm), Err(INVALID_ARGUMENT));
    assert_eq!(
        submit_secret(handle, &create_keys, b"code"),
        Err(INVALID_ARGUMENT)
    );
    assert_eq!(
        submit_secret(handle, &confirm, &[0xff, 0xfe]),
        Err(INVALID_ARGUMENT)
    );
    // No keys wait yet. An empty code is a code that opens nothing.
    let ticket = submit_secret(handle, &confirm, b"").unwrap();
    assert_eq!(
        completed(ticket),
        recovery(pb::RecoveryOutcome::NothingToConfirm)
    );
    assert_eq!(take_secret(handle, ticket), Ok(None));

    // The beginning: the account has no keys, the host creates the device
    // key, and the code waits under the ticket.
    let ticket = submit(handle, &create_keys).unwrap();
    let (token, kind) = effect();
    assert_eq!(kind, read_account);
    assert_eq!(answer(&token, 404, b"{}"), OK);
    let (token, kind) = effect();
    assert_eq!(kind, pb::EffectKind::CreateDeviceKey(Box::default()));
    assert_eq!(give_key(&token), OK);
    assert_eq!(
        completed(ticket),
        account_keys(pb::AccountKeysState::RecoveryCode)
    );
    // Another ticket and another mount name no secret.
    assert_eq!(take_secret(handle, ticket + 1), Ok(None));
    assert_eq!(take_secret(handle + (1 << 32), ticket), Err(INVALID_HANDLE));
    let code = take_secret(handle, ticket).unwrap().unwrap();
    assert_eq!(take_secret(handle, ticket), Ok(None));
    let text = std::str::from_utf8(&code).unwrap();
    assert!(phi_core::keys::recovery::decode(text).is_ok());

    // A code that opens nothing sends nothing.
    let ticket = submit_secret(handle, &confirm, b"not the code").unwrap();
    let (token, kind) = effect();
    assert_eq!(kind, pb::EffectKind::ReadDeviceKey(Box::default()));
    assert_eq!(give_key(&token), OK);
    assert_eq!(completed(ticket), recovery(pb::RecoveryOutcome::WrongCode));

    // The code that the host took creates the account's keys.
    let ticket = submit_secret(handle, &confirm, &code).unwrap();
    let (token, kind) = effect();
    assert_eq!(kind, pb::EffectKind::ReadDeviceKey(Box::default()));
    assert_eq!(give_key(&token), OK);
    let (token, kind) = effect();
    let pb::EffectKind::Http(request) = kind else {
        panic!("{kind:?}")
    };
    assert_eq!(
        (request.method, request.path.as_str(), request.content_type),
        (
            pb::HttpMethod::Put,
            "/keys/v1/account",
            pb::HttpContentType::Json
        )
    );
    let body = request.body.unwrap();
    // The request holds no code and no device key.
    assert!(!body.windows(code.len()).any(|window| window == code));
    assert_eq!(answer(&token, 204, b""), OK);
    // The create's answer named no key state, so the core reads the account
    // back before it goes on, and finds the recovery envelope that it sent.
    let (token, kind) = effect();
    assert_eq!(kind, read_account);
    assert_eq!(answer(&token, 200, &body), OK);
    assert_eq!(completed(ticket), recovery(pb::RecoveryOutcome::Confirmed));
    let ticket = submit(handle, &create_keys).unwrap();
    assert_eq!(
        completed(ticket),
        account_keys(pb::AccountKeysState::Confirmed)
    );
    assert_eq!(take_secret(handle, ticket), Ok(None));

    // The registration of the device. A text with a NUL is refused at the
    // call; the work then walks the service's requests, which this host
    // answers from what the core itself sent.
    let register = |name: &str| pb::Submission {
        work: Some(pb::SubmissionWork::RegisterDevice(Box::new(
            pb::RegisterDevice {
                store: store.clone(),
                name: name.into(),
                platform: "macos".into(),
            },
        ))),
    };
    assert_eq!(submit(handle, &register("M\0c")), Err(INVALID_ARGUMENT));
    let ticket = submit(handle, &register("Synthetic Mac")).unwrap();
    let (token, kind) = effect();
    assert_eq!(kind, pb::EffectKind::ReadDeviceKey(Box::default()));
    assert_eq!(give_key(&token), OK);
    let request = |method: pb::HttpMethod| {
        let (token, kind) = effect();
        let pb::EffectKind::Http(request) = kind else {
            panic!("{kind:?}")
        };
        assert_eq!(request.method, method);
        (token, *request)
    };
    let (token, list) = request(pb::HttpMethod::Get);
    assert_eq!(list.path, "/keys/v1/devices");
    assert_eq!(answer(&token, 200, b"[]"), OK);
    let (token, registration) = request(pb::HttpMethod::Post);
    assert_eq!(
        (registration.path.as_str(), registration.content_type),
        ("/keys/v1/devices", pb::HttpContentType::Json)
    );
    let device: serde_json::Value =
        serde_json::from_slice(registration.body.as_ref().unwrap()).unwrap();
    assert_eq!(device["name"], "Synthetic Mac");
    assert_eq!(device["platform"], "macos");
    assert_eq!(answer(&token, 204, b""), OK);
    let (token, list) = request(pb::HttpMethod::Get);
    assert_eq!(list.path, "/keys/v1/devices");
    let listed = serde_json::to_vec(&serde_json::json!([{
        "device_key_id": device["device_key_id"],
        "public_key": device["public_key"],
        "status": "active",
    }]))
    .unwrap();
    assert_eq!(answer(&token, 200, &listed), OK);
    let (token, envelope) = request(pb::HttpMethod::Get);
    assert_eq!(
        envelope.path,
        format!(
            "/keys/v1/devices/{}/envelope",
            device["device_key_id"].as_str().unwrap()
        )
    );
    let held =
        serde_json::to_vec(&serde_json::json!({"ark_envelope": device["ark_envelope"]})).unwrap();
    assert_eq!(answer(&token, 200, &held), OK);
    // The account has no data key: the core creates one and reads it again.
    let (token, read) = request(pb::HttpMethod::Get);
    assert_eq!(read.path, "/keys/v1/domains/phi");
    assert_eq!(answer(&token, 404, b"{}"), OK);
    let (token, create) = request(pb::HttpMethod::Put);
    assert_eq!(create.path, "/keys/v1/domains/phi");
    let created = create.body.unwrap();
    assert_eq!(answer(&token, 201, b""), OK);
    let (token, read) = request(pb::HttpMethod::Get);
    assert_eq!(read.path, "/keys/v1/domains/phi");
    assert_eq!(answer(&token, 200, &created), OK);
    assert_eq!(
        completed(ticket),
        pb::CompletedResult::DeviceRegistration(Box::new(pb::DeviceRegistration {
            outcome: pb::DeviceRegistrationOutcome::Registered,
        }))
    );
    // No request held the device key or the recovery code.
    for body in [registration.body.as_ref().unwrap(), &created] {
        assert!(!body.windows(code.len()).any(|window| window == code));
        assert!(!body.windows(key.len()).any(|window| window == key));
    }

    // The pairing. The store gets its first rows, with one native Profile,
    // which the host lists whenever the core asks.
    let mut initialize = pb::Submission::decode(
        &fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../compatibility/host/v1/submission_initialize_account_preferences.bin"),
        )
        .unwrap(),
    )
    .unwrap();
    let Some(pb::SubmissionWork::Execute(execute)) = &mut initialize.work else {
        panic!()
    };
    execute.store = store.clone();
    let Some(pb::CommandKind::InitializeAccount(first)) =
        &mut execute.command.as_mut().unwrap().kind
    else {
        panic!()
    };
    first.profiles.truncate(1);
    let natives = first.profiles.clone();
    let ticket = submit(handle, &initialize).unwrap();
    assert!(matches!(completed(ticket), pb::CompletedResult::Outcome(_)));
    // A host for the pairing: the device key, the native Profiles, the
    // account's Profile registry, which keeps what the core creates, and the
    // sync service of an account that holds nothing.
    let sync = sync_service::Service::default();
    let registry: std::cell::RefCell<Vec<(String, serde_json::Value)>> = Default::default();
    let pairs = |ticket: u64| -> (Vec<String>, pb::CompletedResult) {
        let mut asked = Vec::new();
        loop {
            let effect = match next(handle) {
                pb::EventKind::Changed(_) => continue,
                pb::EventKind::Completed(completed) => {
                    assert_eq!(completed.ticket, ticket);
                    return (asked, completed.result.unwrap());
                }
                pb::EventKind::Effect(effect) => effect,
                other => panic!("{other:?}"),
            };
            let token = effect.token.unwrap();
            match effect.kind.unwrap() {
                pb::EffectKind::ReadDeviceKey(_) => assert_eq!(give_key(&token), OK),
                pb::EffectKind::ObserveProfiles(_) => {
                    let list = pb::EffectCompletion {
                        token: Some(token),
                        result: Some(pb::EffectCompletionResult::Profiles(Box::new(
                            pb::NativeProfileList {
                                kind: Some(pb::NativeProfileListKind::Observed(Box::new(
                                    pb::NativeProfiles {
                                        profiles: natives.clone(),
                                    },
                                ))),
                            },
                        ))),
                    };
                    assert_eq!(complete(&list), OK);
                    asked.push("native Profiles".to_owned());
                }
                pb::EffectKind::Http(request) => {
                    let body = request.body.clone().unwrap_or_default();
                    let (name, status, body) = match (request.method, request.path.as_str()) {
                        (pb::HttpMethod::Get, "/keys/v1/profiles") => {
                            let list: Vec<_> = registry
                                .borrow()
                                .iter()
                                .map(|(id, _)| serde_json::json!({"profile_uuid": id}))
                                .collect();
                            ("list", 200, serde_json::to_vec(&list).unwrap())
                        }
                        (method, path) if path.starts_with("/keys/v1/profiles/") => {
                            let id = &path["/keys/v1/profiles/".len()..];
                            let held = registry
                                .borrow()
                                .iter()
                                .find(|(held, _)| held == id)
                                .cloned();
                            match (method, held) {
                                (pb::HttpMethod::Get, Some((id, envelope))) => (
                                    "read",
                                    200,
                                    serde_json::to_vec(&serde_json::json!({
                                        "profile_uuid": id,
                                        "profile_key_envelope": envelope,
                                    }))
                                    .unwrap(),
                                ),
                                (pb::HttpMethod::Get, None) => ("read", 404, b"{}".to_vec()),
                                (pb::HttpMethod::Put, None) => {
                                    assert_eq!(request.content_type, pb::HttpContentType::Json);
                                    let sent: serde_json::Value =
                                        serde_json::from_slice(&body).unwrap();
                                    registry.borrow_mut().push((
                                        id.to_owned(),
                                        sent["profile_key_envelope"].clone(),
                                    ));
                                    ("create", 204, Vec::new())
                                }
                                other => panic!("{other:?}"),
                            }
                        }
                        (pb::HttpMethod::Post, path) if path.starts_with("/chromium-sync/") => {
                            assert_eq!(request.content_type, pb::HttpContentType::OctetStream);
                            ("pull", 200, sync.pull(&body, 100))
                        }
                        other => panic!("{other:?}"),
                    };
                    assert_eq!(answer(&token, status, &body), OK);
                    asked.push(name.to_owned());
                }
                other => panic!("{other:?}"),
            }
        }
    };
    let review = pb::Submission {
        work: Some(pb::SubmissionWork::ReviewPairing(Box::new(
            pb::ReviewPairing {
                store: store.clone(),
            },
        ))),
    };
    let confirm_pairing = pb::Submission {
        work: Some(pb::SubmissionWork::ConfirmPairing(Box::new(
            pb::ConfirmPairing {
                store: store.clone(),
                choices: None,
            },
        ))),
    };
    // A confirmation without a review has nothing to confirm.
    let ticket = submit(handle, &confirm_pairing).unwrap();
    assert_eq!(
        pairs(ticket),
        (
            Vec::new(),
            pb::CompletedResult::Pairing(Box::new(pb::Pairing {
                outcome: pb::PairingOutcome::NothingReviewed,
            }))
        )
    );
    // The review reads the account, which holds nothing.
    let ticket = submit(handle, &review).unwrap();
    assert_eq!(
        pairs(ticket),
        (
            ["list", "pull", "native Profiles"]
                .map(str::to_owned)
                .to_vec(),
            pb::CompletedResult::PairingReview(Box::new(pb::PairingReview {
                state: pb::PairingReviewState::NothingToChoose,
                view: None,
            }))
        )
    );
    // The confirmation registers the Profile of the device and completes.
    let ticket = submit(handle, &confirm_pairing).unwrap();
    let (asked, result) = pairs(ticket);
    assert_eq!(
        result,
        pb::CompletedResult::Pairing(Box::new(pb::Pairing {
            outcome: pb::PairingOutcome::Paired,
        }))
    );
    assert_eq!(
        asked,
        [
            "list",
            "pull",
            "native Profiles",
            "read",
            "create",
            "read",
            "list",
            "read",
            "pull",
            "native Profiles",
            "list",
            "read",
            "pull",
            "native Profiles",
            "read",
            "read",
        ]
    );
    assert_eq!(registry.borrow().len(), 1);
    // The device is paired, and sync has something to unlock.
    let ticket = submit(handle, &review).unwrap();
    assert_eq!(
        pairs(ticket),
        (
            Vec::new(),
            pb::CompletedResult::PairingReview(Box::new(pb::PairingReview {
                state: pb::PairingReviewState::Paired,
                view: None,
            }))
        )
    );
    let ticket = submit(handle, &unlock_sync(&store)).unwrap();
    loop {
        match next(handle) {
            pb::EventKind::Completed(completed) => {
                assert_eq!(
                    (completed.ticket, completed.result),
                    (
                        ticket,
                        Some(pb::CompletedResult::SyncUnlock(Box::new(pb::SyncUnlock {
                            start: pb::SyncUnlockStart::Started,
                        })))
                    )
                );
                break;
            }
            // The unlock asks for the device key before its answer arrives.
            pb::EventKind::Effect(_) | pb::EventKind::Sync(_) | pb::EventKind::Changed(_) => {}
            // ABI 1.40: the reduced status that the unlock's first
            // announcement composes, a replaceable slot that the poll hands
            // out whenever no ordered event waits, so before the answer or
            // after it.
            pb::EventKind::SyncReport(_) => {}
            other => panic!("{other:?}"),
        }
    }

    // A second device of the account, with a store and a key of its own,
    // joins with the recovery code through the same secret call. The host
    // answers the read of the account's keys with what the first device
    // created.
    let second_account = Account::new();
    let second = open(&second_account.request(true));
    let second_store = match next(second) {
        pb::EventKind::MountReady(ready) => ready.store,
        other => panic!("{other:?}"),
    };
    let join_account = pb::Submission {
        work: Some(pb::SubmissionWork::JoinWithRecovery(Box::new(
            pb::JoinWithRecovery {
                store: second_store,
                name: "Second Mac".into(),
                platform: "macos".into(),
            },
        ))),
    };
    // The join is no work without its code.
    assert_eq!(submit(second, &join_account), Err(INVALID_ARGUMENT));
    let second_key = [112u8; 32];
    let joins = |secret: &[u8]| -> pb::CompletedResult {
        let ticket = submit_secret(second, &join_account, secret).unwrap();
        loop {
            match next(second) {
                pb::EventKind::Changed(_) => {}
                pb::EventKind::Completed(completed) => {
                    assert_eq!(completed.ticket, ticket);
                    return completed.result.unwrap();
                }
                pb::EventKind::Effect(effect) => {
                    let token = effect.token.unwrap();
                    match effect.kind.unwrap() {
                        // A joining device can have no key yet.
                        pb::EffectKind::CreateDeviceKey(_) => {
                            // SAFETY: a live array of 32 bytes.
                            let status = unsafe {
                                phi_core_complete_effect_secret_v1(
                                    second,
                                    token.mount,
                                    token.serial,
                                    second_key.as_ptr(),
                                    second_key.len(),
                                )
                            };
                            assert_eq!(status, OK);
                        }
                        pb::EffectKind::Http(request) => {
                            assert_eq!(
                                (request.method, request.path.as_str()),
                                (pb::HttpMethod::Get, "/keys/v1/account")
                            );
                            let mut held: serde_json::Value =
                                serde_json::from_slice(&body).unwrap();
                            held["ark_generation"] = 1.into();
                            let completion = pb::EffectCompletion {
                                token: Some(token),
                                result: Some(pb::EffectCompletionResult::Http(Box::new(
                                    pb::HttpAnswer {
                                        kind: Some(pb::HttpAnswerKind::Response(Box::new(
                                            pb::HttpResponse {
                                                status: 200,
                                                body: serde_json::to_vec(&held).unwrap(),
                                                date: Vec::new(),
                                                retry_after: Vec::new(),
                                            },
                                        ))),
                                    },
                                ))),
                            };
                            let bytes = completion.encode();
                            // SAFETY: a live slice.
                            let status = unsafe {
                                phi_core_complete_effect_v1(second, bytes.as_ptr(), bytes.len())
                            };
                            assert_eq!(status, OK);
                        }
                        other => panic!("{other:?}"),
                    }
                }
                other => panic!("{other:?}"),
            }
        }
    };
    let joined =
        |outcome: pb::JoinOutcome| pb::CompletedResult::Join(Box::new(pb::Join { outcome }));
    assert_eq!(joins(b"not the code"), joined(pb::JoinOutcome::WrongCode));
    assert_eq!(joins(&code), joined(pb::JoinOutcome::Joined));
    assert_eq!(phi_core_begin_close_v1(second, 0), OK);
    let second_closed = join(second);
    assert_eq!(second_closed.report, pb::CloseReport::Clean);
    for event in &second_closed.undelivered {
        let bytes = event.encode();
        assert!(!bytes.windows(code.len()).any(|window| window == code));
    }
    // A code that is no text is refused for a join as for a confirmation,
    // and nothing is accepted.
    let no_text = pb::Submission {
        work: Some(pb::SubmissionWork::JoinWithRecovery(Box::new(
            pb::JoinWithRecovery {
                store: store.clone(),
                name: "Synthetic Mac".into(),
                platform: "macos".into(),
            },
        ))),
    };
    assert_eq!(
        submit_secret(handle, &no_text, &[0xff, 0xfe]),
        Err(INVALID_ARGUMENT)
    );

    assert_eq!(phi_core_begin_close_v1(handle, 0), OK);
    let closed = join(handle);
    assert_eq!(closed.report, pb::CloseReport::Clean);
    // No event of the mount held the code.
    for event in &closed.undelivered {
        let bytes = event.encode();
        assert!(!bytes.windows(code.len()).any(|window| window == code));
    }
    assert_eq!(take_secret(handle, ticket), Err(INVALID_HANDLE));
    assert_eq!(submit_secret(handle, &confirm, &code), Err(INVALID_HANDLE));
}

#[test]
fn the_secret_calls_check_their_arguments_before_anything_is_read_or_written() {
    let confirm = pb::Submission {
        work: Some(pb::SubmissionWork::ConfirmRecovery(Box::new(
            pb::ConfirmRecovery { store: vec![2; 16] },
        ))),
    }
    .encode();
    let code = b"code";
    let mut ticket = 0u64;
    // SAFETY: every pointer is null or names a live range of the given
    // length, and the outputs are exclusive.
    unsafe {
        assert_eq!(
            phi_core_submit_secret_v1(
                0,
                confirm.as_ptr(),
                confirm.len(),
                code.as_ptr(),
                code.len(),
                ptr::null_mut()
            ),
            INVALID_ARGUMENT
        );
        assert_eq!(
            phi_core_submit_secret_v1(0, ptr::null(), 1, code.as_ptr(), code.len(), &mut ticket),
            INVALID_ARGUMENT
        );
        assert_eq!(
            phi_core_submit_secret_v1(
                0,
                confirm.as_ptr(),
                confirm.len(),
                ptr::null(),
                1,
                &mut ticket
            ),
            INVALID_ARGUMENT
        );
        // The limit of every input holds for a secret too. Nothing is read
        // beyond the limit, so the range need not exist.
        assert_eq!(
            phi_core_submit_secret_v1(
                0,
                confirm.as_ptr(),
                confirm.len(),
                code.as_ptr(),
                MAX_MESSAGE_BYTES + 1,
                &mut ticket
            ),
            TOO_LARGE
        );
        assert_eq!(
            phi_core_submit_secret_v1(
                0,
                confirm.as_ptr(),
                MAX_MESSAGE_BYTES + 1,
                code.as_ptr(),
                code.len(),
                &mut ticket
            ),
            TOO_LARGE
        );
        // A message that is none is refused before the handle is looked at.
        let malformed = [0x38u8, 0x01];
        assert_eq!(
            phi_core_submit_secret_v1(
                0,
                malformed.as_ptr(),
                malformed.len(),
                code.as_ptr(),
                code.len(),
                &mut ticket
            ),
            INVALID_PAYLOAD
        );
        assert_eq!(
            phi_core_submit_secret_v1(
                0,
                confirm.as_ptr(),
                confirm.len(),
                code.as_ptr(),
                code.len(),
                &mut ticket
            ),
            INVALID_HANDLE
        );
        assert_eq!(ticket, 0);

        assert_eq!(
            phi_core_take_secret_v1(0, 1, ptr::null_mut()),
            INVALID_ARGUMENT
        );
        // An output that is not zero is never overwritten.
        let mut held = [1u8; 4];
        let mut used = PhiSecretBuffer {
            data: held.as_mut_ptr(),
            len: held.len(),
        };
        assert_eq!(phi_core_take_secret_v1(0, 1, &mut used), INVALID_ARGUMENT);
        assert_eq!((used.data, used.len), (held.as_mut_ptr(), held.len()));
        let mut out = PhiSecretBuffer::default();
        assert_eq!(phi_core_take_secret_v1(0, 1, &mut out), INVALID_HANDLE);
        assert!(out.data.is_null() && out.len == 0);
    }
}

/// The bytes of a hexadecimal text, for the vectors of RFC 7748.
fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// The public key that `phi_core_device_public_key_v1` writes for a key, or
/// the status of a refusal, which leaves the output unchanged.
fn device_public_key(key: &[u8]) -> Result<Vec<u8>, u32> {
    let mut out = PhiBuffer::default();
    // SAFETY: a live slice of the given length and an exclusive zero output.
    let status = unsafe { phi_core_device_public_key_v1(key.as_ptr(), key.len(), &mut out) };
    if status == OK {
        Ok(take(out))
    } else {
        assert!(out.data.is_null() && out.len == 0);
        Err(status)
    }
}

/// The public key of a device key (ABI 1.68) needs no mount and no handle:
/// the process has none open here. The vectors are those of RFC 7748,
/// section 6.1 (Alice and Bob); OpenSSL 3.6 and CryptoKit derived the same
/// public keys from these private keys, and the same for the clamped form of
/// Alice's key.
#[test]
fn the_public_key_of_a_device_key_follows_rfc_7748_and_needs_no_mount() {
    let vectors = [
        (
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        ),
        (
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
        ),
    ];
    for (private, public) in vectors {
        assert_eq!(device_public_key(&hex(private)), Ok(hex(public)));
    }
    // Alice's key is not clamped (its first byte has the low bits set and its
    // last byte the top bit): its clamped form has the same public key.
    let clamped = "70076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c6a";
    assert_eq!(
        device_public_key(&hex(clamped)),
        device_public_key(&hex(vectors[0].0))
    );
    let mut by_hand = hex(vectors[0].0);
    by_hand[0] &= 248;
    by_hand[31] &= 127;
    by_hand[31] |= 64;
    assert_eq!(by_hand, hex(clamped));
}

/// The answer is the public key that the core itself derives from a device
/// key and checks the host's public keys against: the same bytes as
/// `DevicePrivateKey::public_key`, for the key of the joined test account and
/// for others.
#[test]
fn the_public_key_of_a_device_key_is_the_one_the_core_derives() {
    let mut keys = vec![DEVICE_KEY, [0; 32], [255; 32]];
    keys.extend((1..=16u8).map(|seed| std::array::from_fn(|at| seed.wrapping_mul(31) ^ at as u8)));
    for key in keys {
        let derived = DevicePrivateKey::from_bytes(&key)
            .unwrap()
            .public_key()
            .unwrap();
        assert_eq!(device_public_key(&key), Ok(derived.as_bytes().to_vec()));
    }
}

/// A key that is not 32 bytes, a null key and the output rules are refused
/// before the key is read, and the output stays unchanged.
#[test]
fn the_public_key_call_checks_its_arguments() {
    let key = DEVICE_KEY;
    for len in [0, 1, 16, 31, 33, 64] {
        let bytes = vec![7; len];
        assert_eq!(device_public_key(&bytes), Err(INVALID_ARGUMENT), "{len}");
    }
    let mut out = PhiBuffer::default();
    let mut occupied = PhiBuffer {
        data: ptr::NonNull::<u8>::dangling().as_ptr(),
        len: 1,
    };
    // SAFETY: every pointer is null or names a live range of at least the
    // given length, and the outputs are exclusive; each call returns before
    // it reads a key or writes an output.
    unsafe {
        assert_eq!(
            phi_core_device_public_key_v1(ptr::null(), 32, &mut out),
            INVALID_ARGUMENT
        );
        assert_eq!(
            phi_core_device_public_key_v1(ptr::null(), 0, &mut out),
            INVALID_ARGUMENT
        );
        assert_eq!(
            phi_core_device_public_key_v1(key.as_ptr(), 0, &mut out),
            INVALID_ARGUMENT
        );
        assert_eq!(
            phi_core_device_public_key_v1(key.as_ptr(), key.len(), ptr::null_mut()),
            INVALID_ARGUMENT
        );
        assert_eq!(
            phi_core_device_public_key_v1(key.as_ptr(), key.len(), &mut occupied),
            INVALID_ARGUMENT
        );
    }
    assert!(out.data.is_null() && out.len == 0);
    assert_eq!(occupied.len, 1);
}
