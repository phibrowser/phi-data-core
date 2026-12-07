//! The reduced status of the account's sync through the runtime (ABI 1.40):
//! the last success of this mount, a round running, the named problem, the
//! failed rounds in a row and whether the device must be set up again.
use super::*;
use crate::{SyncProblem, SyncReport};

/// The latest reduced status that the host took since the last call.
fn latest() -> SyncReport {
    *reports().last().expect("a reduced status")
}

#[test]
fn the_reduced_status_follows_the_rounds_and_names_what_it_can() {
    let mut host = Host::ready();
    // The first round begins with `Ready`: the host is told that it runs.
    let told = reports();
    assert!(told.iter().any(|report| report.round_running), "{told:?}");
    let ready = *told.last().unwrap();
    assert_eq!(
        (ready.last_success_ms, ready.problem, ready.failed_rounds),
        (None, None, 0)
    );
    assert!(!ready.setup_required);

    // The pull of the first round gets no answer.
    let pull = host.round_starts(b"", "");
    host.answer(pull, HttpAnswer::NoResponse);
    host.quiet();
    let offline = latest();
    assert_eq!(offline.problem, Some(SyncProblem::Offline));
    assert_eq!((offline.failed_rounds, offline.round_running), (1, false));
    assert_eq!(offline.last_success_ms, None);
    // The status of the unlock stays ready: only the reduced status says
    // that nothing reached the service.
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));

    // A server error.
    host.idle_until_the_poll(0);
    let pull = host.round_starts(b"", "");
    host.answer(pull, status(500));
    host.quiet();
    let error = latest();
    assert_eq!(
        (error.problem, error.failed_rounds),
        (Some(SyncProblem::ServiceError), 2)
    );

    // An answer with 200 that the core cannot take: a failure that this
    // device cannot name, counted.
    host.idle_until_the_poll(POLL_MS);
    let pull = host.round_starts(b"", "");
    host.answer(pull, ok(b"not a page".to_vec()));
    host.quiet();
    let unnamed = latest();
    assert_eq!(
        (unnamed.problem, unnamed.failed_rounds),
        (Some(SyncProblem::UnnamedFailure), 3)
    );
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));

    // A round that publishes everything: the problem and the count go, and
    // the time of the success is the host's wall time.
    host.idle_until_the_poll(2 * POLL_MS);
    let pull = host.round_starts(b"", "");
    host.answer(pull, page(b"m1", false, &[]));
    host.changed();
    host.first_publication();
    host.quiet();
    let published = latest();
    assert_eq!(published.last_success_ms, Some(WALL_MS));
    assert_eq!((published.problem, published.failed_rounds), (None, 0));
    assert!(!published.round_running);

    // The service revoked this device: it must be set up again, and the
    // last success of this mount stays.
    let ticket = host.unlock();
    let devices = host.request(&http::list_devices());
    host.started(ticket, UnlockStart::Started);
    host.answer(devices, host.enrolled.devices("revoked"));
    host.reaches(SyncStatus::NeedsJoin);
    host.quiet();
    let removed = latest();
    assert_eq!(removed.problem, Some(SyncProblem::DeviceRemoved));
    assert!(removed.setup_required);
    assert_eq!(removed.last_success_ms, Some(WALL_MS));
    host.close();
}

#[test]
fn a_pass_without_an_answer_is_offline_and_a_reset_account_needs_a_new_setup() {
    // A pass of the unlock whose device list gets no answer waits, offline.
    let mut host = Host::joined();
    host.unlock_with_key();
    let list = host.request(&http::list_devices());
    host.answer(list, HttpAnswer::NoResponse);
    host.reaches(SyncStatus::Waiting);
    host.quiet();
    let waiting = latest();
    assert_eq!(waiting.problem, Some(SyncProblem::Offline));
    assert!(!waiting.setup_required);
    host.close();

    // The service's store has another birthday: the Store latches the
    // reconfiguration, and the reduced status says that a new setup is
    // required.
    let mut host = Host::ready();
    host.first_round();
    host.idle_until_the_poll(0);
    let pull = host.round_starts(b"m1", BIRTHDAY);
    host.answer(pull, ok(page_of(b"m2", "b2", false, &[])));
    host.changed();
    host.reaches(SyncStatus::Stopped);
    host.quiet();
    let reset = latest();
    assert_eq!(reset.problem, Some(SyncProblem::ResetRequired));
    assert!(reset.setup_required);
    assert_eq!(reset.last_success_ms, Some(WALL_MS));
    host.close();
}

#[test]
fn a_round_without_a_named_cause_fails_unnamed_and_an_interrupted_one_does_not_fail() {
    // The native Profile list of the round has no answer in time: the round
    // fails, and this device cannot name why.
    let mut host = Host::ready();
    let list = host.profiles_effect();
    host.advance(EFFECT_TIMEOUT_MS);
    host.quiet();
    let unanswered = latest();
    assert_eq!(
        (unanswered.problem, unanswered.failed_rounds),
        (Some(SyncProblem::UnnamedFailure), 1)
    );
    host.assert_dead(list, EffectResult::Profiles(Some(natives())));
    host.close();

    // A new pass of the startup ends the round in progress: no failure.
    let mut host = Host::ready();
    let _pull = host.round_starts(b"", "");
    let ticket = host.unlock();
    let _devices = host.request(&http::list_devices());
    host.started(ticket, UnlockStart::Started);
    host.reaches(SyncStatus::Unlocking);
    host.quiet();
    let interrupted = latest();
    assert_eq!((interrupted.problem, interrupted.failed_rounds), (None, 0));
    assert!(!interrupted.round_running);
    host.close();
}
