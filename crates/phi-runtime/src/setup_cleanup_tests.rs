//! The removal of this device, the deletion of the account's sync data and
//! the reconfiguration through the runtime (ABI 1.43), with the synthetic
//! host (its barrier, its sync artifacts and its key storage) and the
//! synthetic key service, which keeps the outcome of a removal under its
//! operation and purges the account on a reset as the service does.
use super::*;
use crate::{CleanupMode, CleanupOutcome, SyncCleanup, host::convert};

#[path = "setup_account_deletion_tests.rs"]
mod account_deletion;
#[path = "imported_enrollment_tests.rs"]
mod imported_enrollment;

const REVOKE: &str = "PUT /keys/v1/revoke-operations/<operation>";
const RESET: &str = "PUT /keys/v1/reset-operations/<operation>";
const QUIESCE: &str = "quiesce";
const LOOKUP: &str = "artifacts lookup";
const REMOVE: &str = "artifacts remove";
const KEY_LOOKUP: &str = "key lookup";
const KEY_STAGE: &str = "key stage";
const KEY_ACTIVATE: &str = "key activate";
const KEY_RETIRE: &str = "key retire";
/// The read of the host's device key that every new removal or reset asks
/// for before anything is staged or sent (the coordinator's ruling (C) of
/// 2026-12-03); a journal that is resumed is not checked again.
const KEY_READ: &str = "device key";

/// What a removal asks for when nothing interrupts it: the revocation, the
/// barrier, the host's artifacts (a lookup, then the removal, whose answer
/// holds the receipt), and the replacement of the device key.
fn removal() -> Vec<&'static str> {
    vec![
        REVOKE,
        QUIESCE,
        LOOKUP,
        REMOVE,
        KEY_LOOKUP,
        KEY_STAGE,
        KEY_ACTIVATE,
        KEY_RETIRE,
    ]
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The operation in a path is written as `<operation>`.
fn operations(asked: Vec<String>) -> Vec<String> {
    asked
        .into_iter()
        .map(|name| match name.rsplit_once('/') {
            Some((head, _)) if head.ends_with("-operations") => format!("{head}/<operation>"),
            _ => name,
        })
        .collect()
}

impl Host {
    pub(super) fn clean(&mut self, mode: CleanupMode) -> Ticket {
        self.runtime
            .submit(
                self.handle,
                Work::SyncCleanup {
                    store: self.store,
                    mode,
                },
            )
            .unwrap()
    }

    /// Runs the flow until it ends, and tells what it asked for.
    pub(super) fn cleans(&mut self, mode: CleanupMode) -> (Vec<String>, SyncCleanup) {
        let ticket = self.clean(mode);
        match self.runs(ticket) {
            (asked, Completion::SyncCleanup(answer)) => (operations(asked), answer),
            (_, other) => panic!("{other:?}"),
        }
    }

    /// Runs the flow up to its `nth` effect (from 1). When `performed`, the
    /// host or the service does that effect and its answer is lost. Then the
    /// mount closes, which ends the work as pending, and a new one opens.
    fn interrupted(&mut self, mode: CleanupMode, nth: usize, performed: bool) -> String {
        let ticket = self.clean(mode);
        let mut seen = 0;
        loop {
            match self.event() {
                // The check of the host's key is no step of the operation.
                Event::Effect {
                    token,
                    effect: Effect::ReadDeviceKey,
                } => {
                    self.does(token, Effect::ReadDeviceKey);
                }
                Event::Effect { token, effect } => {
                    seen += 1;
                    if seen < nth {
                        self.does(token, effect);
                        continue;
                    }
                    let name = match &effect {
                        Effect::Http(request) if performed => {
                            operations(vec![self.served(request).0]).remove(0)
                        }
                        Effect::Http(request) => operations(vec![Self::named(request)]).remove(0),
                        other if performed => self.performs_cleanup(other).0,
                        other => format!("{other:?}"),
                    };
                    let undelivered = self.remount();
                    assert!(
                        undelivered.iter().any(|event| matches!(
                            event,
                            Event::Completed {
                                ticket: answered,
                                completion: Completion::SyncCleanup(SyncCleanup {
                                    outcome: CleanupOutcome::Pending,
                                    ..
                                }),
                            } if *answered == ticket
                        )),
                        "{name}: {undelivered:?}"
                    );
                    return name;
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// Whether the reduced status says that a setup is required. The report
    /// is replaceable and comes after the answer: what waits is taken first.
    fn setup_is_required(&mut self) -> bool {
        while let Some(event) = polled(&self.runtime, self.handle, Duration::from_millis(300)) {
            match event {
                Event::Sync(status) => self.statuses.push(status),
                Event::Changed { .. } => {}
                other => panic!("{other:?}"),
            }
        }
        if let Some(report) = reports().last() {
            self.report = Some(*report);
        }
        self.report.is_some_and(|report| report.setup_required)
    }
}

/// An account of two devices: the first created and paired it, the second
/// joined it and registered.
fn two_devices() -> (Host, Host) {
    let (mut first, code) = Host::paired();
    let mut second = Host::second(&mut first);
    let ticket = second.join(&code);
    let key = second.key_effect(true);
    second.give_key(key, OTHER_DEVICE_KEY);
    assert!(matches!(
        second.runs(ticket).1,
        Completion::Join(Join::Joined)
    ));
    assert_eq!(second.registers_device().1, DeviceRegistration::Registered);
    (first, second)
}

fn status_of(service: &Service, key: [u8; 32]) -> String {
    let id = id_of(key);
    service
        .devices
        .iter()
        .find(|device| device["device_key_id"] == id.as_str())
        .map_or_else(
            || "absent".into(),
            |device| device["status"].as_str().unwrap().to_owned(),
        )
}

#[test]
fn this_device_is_removed_from_the_account_and_its_key_replaced() {
    let (_first, mut second) = two_devices();
    second.cleanup.held = (0..11).collect();
    let (asked, answer) = second.cleans(CleanupMode::RemoveThisDevice);
    assert_eq!(asked, [vec![KEY_READ], removal()].concat());
    assert_eq!(
        answer,
        SyncCleanup {
            mode: CleanupMode::RemoveThisDevice,
            outcome: CleanupOutcome::DeviceRemoved,
        }
    );
    // The service revoked this device only, under one operation; the first
    // device stays active and the account keeps its keys.
    assert_eq!(status_of(&second.service, OTHER_DEVICE_KEY), "revoked");
    assert_eq!(status_of(&second.service, DEVICE_KEY), "active");
    assert!(second.service.account.is_some() && second.service.domain.is_some());
    assert_eq!(second.service.revocations.len(), 1);
    // The host's artifacts are gone with its receipt under the barrier's
    // reference; its key is the one new key that it took, active, and the
    // old one is deleted.
    assert!(second.cleanup.held.is_empty());
    assert_eq!(second.cleanup.receipts, second.cleanup.barriers);
    assert_eq!(second.cleanup.taken, [hex(&second.key)]);
    assert_ne!(second.key, OTHER_DEVICE_KEY);
    assert_eq!(second.cleanup.retired.len(), 1);
    assert!(second.cleanup.old.is_empty());
    assert!(second.setup_is_required());
    // Nothing is left to remove, and the store is set up afresh: its next
    // unlock finds no enrollment.
    let (asked, answer) = second.cleans(CleanupMode::RemoveThisDevice);
    assert!(asked.is_empty());
    assert_eq!(answer.outcome, CleanupOutcome::NotRegistered);
    let ticket = second
        .runtime
        .submit(
            second.handle,
            Work::Unlock {
                store: second.store,
            },
        )
        .unwrap();
    assert!(matches!(
        second.event(),
        Event::Completed {
            ticket: answered,
            completion: Completion::Unlock(UnlockStart::NotEnrolled),
        } if answered == ticket
    ));
    assert!(second.setup_is_required());
}

#[test]
fn the_last_device_is_refused_a_removal_and_deletes_the_accounts_sync_data() {
    let (mut first, _) = Host::paired();
    let (asked, answer) = first.cleans(CleanupMode::RemoveThisDevice);
    assert_eq!(asked, [KEY_READ, REVOKE]);
    assert_eq!(answer.outcome, CleanupOutcome::LastActiveDevice);
    // Nothing changed: the device is active with its key, the journal of
    // the refusal is terminal, and no setup is required.
    assert_eq!(status_of(&first.service, DEVICE_KEY), "active");
    assert_eq!(first.key, DEVICE_KEY);
    assert!(!first.setup_is_required());
    // The reset deletes everything the account holds at the service.
    let (asked, answer) = first.cleans(CleanupMode::ResetAccountSyncData);
    let mut expected = removal();
    expected[0] = RESET;
    assert_eq!(asked, [vec![KEY_READ], expected].concat());
    assert_eq!(
        answer,
        SyncCleanup {
            mode: CleanupMode::ResetAccountSyncData,
            outcome: CleanupOutcome::AccountSyncDataDeleted,
        }
    );
    assert_eq!(first.service.resets, 1);
    assert!(first.service.account.is_none() && first.service.devices.is_empty());
    assert!(first.service.domain.is_none() && first.service.profiles.is_empty());
    assert_ne!(first.key, DEVICE_KEY);
    assert!(first.setup_is_required());
}

#[test]
fn a_reset_is_refused_while_another_device_is_active_and_for_a_device_the_account_lost() {
    let (mut first, mut second) = two_devices();
    first.service = std::mem::take(&mut second.service);
    let (asked, answer) = first.cleans(CleanupMode::ResetAccountSyncData);
    assert_eq!(asked, [KEY_READ, RESET]);
    assert_eq!(answer.outcome, CleanupOutcome::NotLastDevice);
    assert!(first.service.account.is_some());
    assert_eq!(first.service.resets, 0);
    // The account revoked the first device elsewhere and is live without it.
    let id = id_of(DEVICE_KEY);
    for device in &mut first.service.devices {
        if device["device_key_id"] == id.as_str() {
            device["status"] = "revoked".into();
        }
    }
    let (asked, answer) = first.cleans(CleanupMode::ResetAccountSyncData);
    assert_eq!(asked, [KEY_READ, RESET]);
    assert_eq!(answer.outcome, CleanupOutcome::DeviceNotFound);
    assert_eq!(first.service.resets, 0);
    assert_eq!(first.key, DEVICE_KEY);
    assert!(!first.setup_is_required());
}

/// The coordinator's ruling (C) of 2026-12-03 for a native registration: a
/// removal or a reset while the host holds another key than the
/// registration's is refused with the error that the linked rotation would
/// give, before anything is staged or sent; with the registration's key the
/// same removal then completes.
#[test]
fn a_removal_or_reset_over_another_host_key_sends_nothing() {
    let (_first, mut second) = two_devices();
    let devices = second.service.devices.clone();
    second.key = [120; 32];
    for mode in [
        CleanupMode::RemoveThisDevice,
        CleanupMode::ResetAccountSyncData,
    ] {
        let ticket = second.clean(mode);
        let (asked, completion) = second.runs(ticket);
        assert_eq!(asked, [KEY_READ], "{mode:?}");
        assert!(
            matches!(
                completion,
                Completion::Failed(phi_store::data::Error::RecoveryRequired)
            ),
            "{mode:?} {completion:?}"
        );
        assert!(second.service.revocations.is_empty(), "{mode:?}");
        assert_eq!(second.service.resets, 0, "{mode:?}");
        assert_eq!(second.service.devices, devices, "{mode:?}");
        assert!(!second.setup_is_required(), "{mode:?}");
    }
    second.key = OTHER_DEVICE_KEY;
    let (asked, answer) = second.cleans(CleanupMode::RemoveThisDevice);
    assert_eq!(asked, [vec![KEY_READ], removal()].concat());
    assert_eq!(answer.outcome, CleanupOutcome::DeviceRemoved);
}

/// A host whose secret store cannot be read now (ABI 1.67) at the key check
/// of a removal or a reset: whether it holds the registration's key,
/// another or none is not known, so nothing is staged, no rotation is made
/// and nothing is sent. The work answers `Pending`, the old key stays, and
/// nothing is journaled: the same work, once the store can be read, checks
/// the key again and removes the device. A missing key, by contrast, is
/// proof of absence: the removal goes on and its rotation makes the new key
/// active over it (the coordinator's ruling B1).
#[test]
fn a_removal_or_reset_whose_key_cannot_be_read_stages_and_sends_nothing() {
    let (_first, mut second) = two_devices();
    let devices = second.service.devices.clone();
    second.cleanup.unavailable.insert(KEY_READ);
    for mode in [
        CleanupMode::RemoveThisDevice,
        CleanupMode::ResetAccountSyncData,
    ] {
        let (asked, answer) = second.cleans(mode);
        assert_eq!(asked, [KEY_READ], "{mode:?}");
        assert_eq!(
            answer,
            SyncCleanup {
                mode,
                outcome: CleanupOutcome::Pending,
            }
        );
        assert!(second.service.revocations.is_empty(), "{mode:?}");
        assert_eq!(second.service.resets, 0, "{mode:?}");
        assert_eq!(second.service.devices, devices, "{mode:?}");
        assert_eq!(second.key, OTHER_DEVICE_KEY, "{mode:?}");
        assert!(second.cleanup.taken.is_empty(), "{mode:?}");
        assert!(second.cleanup.staged.is_empty(), "{mode:?}");
        assert!(second.cleanup.barriers.is_empty(), "{mode:?}");
        assert!(!second.setup_is_required(), "{mode:?}");
    }
    // Nothing was journaled: the next work checks the key first again.
    second.cleanup.unavailable.clear();
    let (asked, answer) = second.cleans(CleanupMode::RemoveThisDevice);
    assert_eq!(asked, [vec![KEY_READ], removal()].concat());
    assert_eq!(answer.outcome, CleanupOutcome::DeviceRemoved);
    assert_ne!(second.key, OTHER_DEVICE_KEY);

    // The contrast: the same removal over a missing key goes on.
    let (_first, mut second) = two_devices();
    second.cleanup.missing_key = true;
    let (asked, answer) = second.cleans(CleanupMode::RemoveThisDevice);
    assert_eq!(asked, [vec![KEY_READ], removal()].concat());
    assert_eq!(answer.outcome, CleanupOutcome::DeviceRemoved);
    assert_eq!(second.service.revocations.len(), 1);
    assert_eq!(second.cleanup.taken, [hex(&second.key)]);
}

#[test]
fn a_reconfiguration_asks_the_service_nothing_and_keeps_the_device_key() {
    let (_first, mut second) = two_devices();
    let devices = second.service.devices.clone();
    let (asked, answer) = second.cleans(CleanupMode::Reconfigure);
    assert_eq!(asked, [QUIESCE, LOOKUP, REMOVE]);
    assert_eq!(
        answer,
        SyncCleanup {
            mode: CleanupMode::Reconfigure,
            outcome: CleanupOutcome::Reconfigured,
        }
    );
    assert_eq!(second.service.devices, devices);
    assert_eq!(second.key, OTHER_DEVICE_KEY);
    assert!(second.cleanup.taken.is_empty() && second.cleanup.staged.is_empty());
    assert!(second.setup_is_required());
}

#[test]
fn each_admission_outcome_is_named() {
    // A store that never registered has nothing to remove or clear.
    let mut host = Host::new();
    for mode in [
        CleanupMode::Reconfigure,
        CleanupMode::RemoveThisDevice,
        CleanupMode::ResetAccountSyncData,
    ] {
        let (asked, answer) = host.cleans(mode);
        assert!(asked.is_empty());
        assert_eq!(
            answer,
            SyncCleanup {
                mode,
                outcome: CleanupOutcome::NotRegistered,
            }
        );
    }
    // A reset whose request has no answer yet waits: the removal names it
    // and runs nothing, and a setup is required.
    let (mut first, _) = Host::paired();
    first.interrupted(CleanupMode::ResetAccountSyncData, 1, false);
    let (asked, answer) = first.cleans(CleanupMode::RemoveThisDevice);
    assert!(asked.is_empty());
    assert_eq!(
        answer,
        SyncCleanup {
            mode: CleanupMode::ResetAccountSyncData,
            outcome: CleanupOutcome::OtherPending,
        }
    );
    assert!(first.setup_is_required());
    // The token is refused: the operation stays, and the same work resumes
    // it.
    let ticket = first.clean(CleanupMode::ResetAccountSyncData);
    let (token, request) = first.request();
    assert_eq!(operations(vec![Host::named(&request)]), [RESET]);
    first.answer(token, response(401, b"{}"));
    assert!(matches!(
        first.event(),
        Event::Completed {
            ticket: answered,
            completion: Completion::SyncCleanup(SyncCleanup { outcome: CleanupOutcome::NotSignedIn, .. }),
        } if answered == ticket
    ));
    // Another step of the setup waits for the host.
    let list = first
        .runtime
        .submit(first.handle, Work::ListDevices { store: first.store })
        .unwrap();
    let (waiting, _) = first.request();
    let ticket = first.clean(CleanupMode::ResetAccountSyncData);
    assert!(matches!(
        first.event(),
        Event::Completed {
            ticket: answered,
            completion: Completion::SyncCleanup(SyncCleanup { outcome: CleanupOutcome::Busy, .. }),
        } if answered == ticket
    ));
    first.answer(waiting, HttpAnswer::NoResponse);
    assert!(matches!(first.event(), Event::Completed { ticket, .. } if ticket == list));
    // Another store's work is refused.
    let ticket = first
        .runtime
        .submit(
            first.handle,
            Work::SyncCleanup {
                store: StoreId::from_bytes([9; 16]),
                mode: CleanupMode::Reconfigure,
            },
        )
        .unwrap();
    assert!(matches!(
        first.event(),
        Event::Completed {
            ticket: answered,
            completion: Completion::Failed(phi_store::data::Error::StaleSession),
        } if answered == ticket
    ));
    // The reset still goes through.
    let (asked, answer) = first.cleans(CleanupMode::ResetAccountSyncData);
    assert_eq!(asked[0], RESET);
    assert_eq!(answer.outcome, CleanupOutcome::AccountSyncDataDeleted);
    assert_eq!(first.service.resets, 1);
}

#[test]
fn a_removal_that_any_step_interrupted_resumes_its_operation() {
    let steps = removal().len();
    for nth in 1..=steps {
        for performed in [false, true] {
            let (_first, mut second) = two_devices();
            second.cleanup.held = (0..11).collect();
            let name = second.interrupted(CleanupMode::RemoveThisDevice, nth, performed);
            let case = format!("{nth} {name}, performed {performed}");
            let (_, answer) = second.cleans(CleanupMode::RemoveThisDevice);
            assert_eq!(answer.outcome, CleanupOutcome::DeviceRemoved, "{case}");
            // One operation at the service and one revoked device; one new
            // active key, the old one gone; the artifacts cleared.
            assert_eq!(second.service.revocations.len(), 1, "{case}");
            assert_eq!(
                status_of(&second.service, OTHER_DEVICE_KEY),
                "revoked",
                "{case}"
            );
            assert_eq!(status_of(&second.service, DEVICE_KEY), "active", "{case}");
            assert_eq!(second.cleanup.retired.len(), 1, "{case}");
            assert!(second.cleanup.old.is_empty(), "{case}");
            assert!(second.cleanup.held.is_empty(), "{case}");
            assert!(second.setup_is_required(), "{case}");
            // The device's key is the last one that the host took; a stage
            // that the host never ran left a key that no one kept, and the
            // next stage generated another.
            assert_ne!(second.key, OTHER_DEVICE_KEY, "{case}");
            assert_eq!(
                second.cleanup.taken.last(),
                Some(&hex(&second.key)),
                "{case}"
            );
            assert_eq!(second.cleanup.staged.len(), 1, "{case}");
            assert_eq!(second.cleanup.taken.len(), 1, "{case}");
        }
    }
}

#[test]
fn the_new_device_key_crosses_once_and_leaves_no_trace() {
    let (_first, mut second) = two_devices();
    let ticket = second.clean(CleanupMode::RemoveThisDevice);
    // Every event, encoded as the boundary encodes it.
    let mut messages = Vec::new();
    let mut stages = 0;
    loop {
        match second.event() {
            Event::Effect { token, effect } => {
                messages.push(convert::event(Event::Effect {
                    token,
                    effect: effect.clone(),
                }));
                // No debug form of the effect holds a secret either.
                messages.push(format!("{effect:?}").into_bytes());
                let secret = match &effect {
                    Effect::DeviceKeyRotation {
                        step: crate::RotationStep::Stage,
                        secret_ticket,
                        ..
                    } => Some(secret_ticket.unwrap()),
                    _ => None,
                };
                second.does(token, effect);
                // The host took the key once; the ticket names nothing more.
                if let Some(secret) = secret {
                    stages += 1;
                    assert_eq!(second.take(secret), None);
                }
            }
            Event::Completed {
                ticket: answered,
                completion: Completion::SyncCleanup(answer),
            } if answered == ticket => {
                messages.push(convert::event(Event::Completed {
                    ticket,
                    completion: Completion::SyncCleanup(answer),
                }));
                assert_eq!(answer.outcome, CleanupOutcome::DeviceRemoved);
                break;
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(stages, 1);
    let taken = second.cleanup.taken[0].clone();
    let key = second.key;
    assert_eq!(taken, hex(&key));
    let closed = close(&second.runtime, second.handle);
    for event in closed.undelivered {
        messages.push(convert::event(event));
    }
    // No message or event holds the key, in either form.
    for bytes in &messages {
        assert!(!bytes.windows(64).any(|window| window == taken.as_bytes()));
        assert!(!bytes.windows(32).any(|window| window == key));
    }
    // No file of the account holds it: the Store keeps its public key only.
    for entry in fs::read_dir(&second.account.directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            let bytes = fs::read(&path).unwrap();
            assert!(
                !bytes.windows(64).any(|window| window == taken.as_bytes()),
                "{path:?}"
            );
            assert!(!bytes.windows(32).any(|window| window == key), "{path:?}");
        }
    }
}

#[test]
fn a_key_that_the_host_did_not_keep_is_wiped_and_a_new_one_is_made() {
    let (_first, mut second) = two_devices();
    // The host cannot keep a key now: it takes none and answers that it
    // cannot. The key that waited is wiped with that answer.
    second.cleanup.ignores_keys = true;
    let ticket = second.clean(CleanupMode::RemoveThisDevice);
    let mut stage = None;
    let answer = loop {
        match second.event() {
            Event::Effect { token, effect } => {
                if let Effect::DeviceKeyRotation {
                    step: crate::RotationStep::Stage,
                    secret_ticket,
                    ..
                } = &effect
                {
                    stage = *secret_ticket;
                }
                second.does(token, effect);
            }
            Event::Completed {
                ticket: answered,
                completion: Completion::SyncCleanup(answer),
            } if answered == ticket => break answer,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(answer.outcome, CleanupOutcome::Pending);
    assert_eq!(second.take(stage.unwrap()), None);
    // The old key stays the device's key: nothing was activated.
    assert_eq!(second.key, OTHER_DEVICE_KEY);
    assert!(second.cleanup.taken.is_empty() && second.cleanup.staged.is_empty());
    // The same work resumes: the lookup proves that nothing is staged, a new
    // key is made, and the host keeps that one.
    second.cleanup.ignores_keys = false;
    let (asked, answer) = second.cleans(CleanupMode::RemoveThisDevice);
    assert_eq!(asked, [KEY_LOOKUP, KEY_STAGE, KEY_ACTIVATE, KEY_RETIRE]);
    assert_eq!(answer.outcome, CleanupOutcome::DeviceRemoved);
    assert_eq!(second.cleanup.taken, [hex(&second.key)]);
}

#[test]
fn a_host_effect_that_cannot_be_answered_leaves_the_operation_to_resume() {
    for (effect, before) in [
        ("quiesce", vec![KEY_READ, REVOKE]),
        ("artifacts", vec![KEY_READ, REVOKE, QUIESCE]),
        ("rotation", vec![KEY_READ, REVOKE, QUIESCE, LOOKUP, REMOVE]),
    ] {
        let (_first, mut second) = two_devices();
        second.cleanup.unavailable.insert(effect);
        let (asked, answer) = second.cleans(CleanupMode::RemoveThisDevice);
        assert_eq!(answer.outcome, CleanupOutcome::Pending, "{effect}");
        assert_eq!(asked.len(), before.len() + 1, "{effect}");
        assert_eq!(asked[..before.len()], before[..], "{effect}");
        assert!(second.setup_is_required(), "{effect}");
        second.cleanup.unavailable.clear();
        let (_, answer) = second.cleans(CleanupMode::RemoveThisDevice);
        assert_eq!(answer.outcome, CleanupOutcome::DeviceRemoved, "{effect}");
        assert_eq!(second.service.revocations.len(), 1, "{effect}");
    }
}

#[test]
fn a_reset_whose_answer_was_lost_is_sent_again_under_its_operation() {
    let (mut first, _) = Host::paired();
    // The service purged the account; the answer never arrived.
    let name = first.interrupted(CleanupMode::ResetAccountSyncData, 1, true);
    assert_eq!(name, RESET);
    assert_eq!(first.service.resets, 1);
    assert!(first.setup_is_required());
    // The same work sends the same operation again; the service answers it
    // from the emptied account, and the local chain follows.
    let (asked, answer) = first.cleans(CleanupMode::ResetAccountSyncData);
    let mut expected = removal();
    expected[0] = RESET;
    assert_eq!(asked, expected);
    assert_eq!(answer.outcome, CleanupOutcome::AccountSyncDataDeleted);
    assert_eq!(first.service.resets, 2);
    let operations = &first.service.reset_operations;
    assert_eq!(operations.len(), 2);
    assert_eq!(operations[0], operations[1]);
    // An interruption at each later step resumes as the removal does.
    for nth in 2..=expected.len() {
        let (mut first, _) = Host::paired();
        let name = first.interrupted(CleanupMode::ResetAccountSyncData, nth, true);
        let (_, answer) = first.cleans(CleanupMode::ResetAccountSyncData);
        assert_eq!(
            answer.outcome,
            CleanupOutcome::AccountSyncDataDeleted,
            "{nth} {name}"
        );
        assert_eq!(first.service.resets, 1, "{nth} {name}");
        assert_eq!(first.cleanup.retired.len(), 1, "{nth} {name}");
        assert_ne!(first.key, DEVICE_KEY, "{nth} {name}");
    }
}

#[test]
fn a_cleanup_ends_the_unlock_of_the_old_enrollment_first() {
    let (mut first, _) = Host::paired();
    let ticket = first
        .runtime
        .submit(first.handle, Work::Unlock { store: first.store })
        .unwrap();
    loop {
        match next(&first.runtime, first.handle) {
            Event::Completed {
                ticket: answered,
                completion: Completion::Unlock(UnlockStart::Started),
            } if answered == ticket => break,
            Event::Effect { token, effect } => {
                first.does(token, effect);
            }
            Event::Sync(status) => first.statuses.push(status),
            other => panic!("{other:?}"),
        }
    }
    first.settles();
    assert_eq!(first.statuses.last(), Some(&SyncStatus::Ready));
    let ticket = first.clean(CleanupMode::Reconfigure);
    let answer = loop {
        match next(&first.runtime, first.handle) {
            Event::Completed {
                ticket: answered,
                completion: Completion::SyncCleanup(answer),
            } if answered == ticket => break answer,
            Event::Effect { token, effect } => {
                first.does(token, effect);
            }
            Event::Sync(status) => first.statuses.push(status),
            Event::Changed { .. } => {}
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(answer.outcome, CleanupOutcome::Reconfigured);
    // The host was told that the unlock stopped before the barrier, and no
    // round of the old enrollment runs afterwards.
    assert_eq!(first.statuses.last(), Some(&SyncStatus::Stopped));
    assert!(first.settles().is_empty());
}

/// Finding V7 of the first real-device run (2026-11-24): a reset that the
/// service refuses stopped the unlock and nothing started it again.
#[test]
fn a_refused_cleanup_starts_the_unlock_that_it_stopped_again() {
    let (mut first, mut second) = two_devices();
    first.service = std::mem::take(&mut second.service);
    let ticket = first
        .runtime
        .submit(first.handle, Work::Unlock { store: first.store })
        .unwrap();
    loop {
        match next(&first.runtime, first.handle) {
            Event::Completed {
                ticket: answered,
                completion: Completion::Unlock(UnlockStart::Started),
            } if answered == ticket => break,
            Event::Effect { token, effect } => {
                first.does(token, effect);
            }
            Event::Sync(status) => first.statuses.push(status),
            other => panic!("{other:?}"),
        }
    }
    first.settles();
    assert_eq!(first.statuses.last(), Some(&SyncStatus::Ready));
    let before = first.statuses.len();
    let ticket = first.clean(CleanupMode::ResetAccountSyncData);
    let answer = loop {
        match next(&first.runtime, first.handle) {
            Event::Completed {
                ticket: answered,
                completion: Completion::SyncCleanup(answer),
            } if answered == ticket => break answer,
            Event::Effect { token, effect } => {
                first.does(token, effect);
            }
            Event::Sync(status) => first.statuses.push(status),
            Event::Changed { .. } => {}
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(answer.outcome, CleanupOutcome::NotLastDevice);
    assert_eq!(first.service.resets, 0);
    // The cleanup stopped the unlock before it asked the service; after the
    // refusal the unlock runs again and reaches its end without the host.
    first.settles();
    let after = &first.statuses[before..];
    assert_eq!(after.first(), Some(&SyncStatus::Stopped), "{after:?}");
    assert_eq!(after.last(), Some(&SyncStatus::Ready), "{after:?}");
    assert!(!first.setup_is_required());
}

#[test]
fn a_removal_that_left_no_receipt_is_looked_up_and_removed_again() {
    let (_first, mut second) = two_devices();
    second.cleanup.held = (0..11).collect();
    // The host's first removal clears part of its artifacts and writes no
    // receipt.
    second.cleanup.partial = true;
    let (asked, answer) = second.cleans(CleanupMode::Reconfigure);
    assert_eq!(asked, [QUIESCE, LOOKUP, REMOVE, LOOKUP, REMOVE]);
    assert_eq!(answer.outcome, CleanupOutcome::Reconfigured);
    assert!(second.cleanup.held.is_empty());
    assert_eq!(second.cleanup.receipts.len(), 1);
}

#[test]
fn a_device_key_that_waits_is_never_dropped_for_another_secret() {
    use crate::{Mount, SecretKind};
    let secret = || SecretText::from_utf8(b"s").unwrap();
    let mut secrets = std::collections::VecDeque::from([
        (1, SecretKind::DeviceKey, secret()),
        (2, SecretKind::Passphrase, secret()),
        (3, SecretKind::Passphrase, secret()),
        (4, SecretKind::RecoveryCode, secret()),
    ]);
    Mount::make_room(&mut secrets);
    let kept: Vec<u64> = secrets.iter().map(|(ticket, _, _)| *ticket).collect();
    assert_eq!(kept, [1, 3, 4]);
}
