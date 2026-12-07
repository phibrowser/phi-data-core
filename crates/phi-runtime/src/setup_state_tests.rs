//! Where a setup stands, and the cancellation of a join, through the runtime.
//! The stages of the creation of the account's keys and of a join that the
//! service ended are shown where those are witnessed, in `setup_tests.rs` and
//! `setup_join_tests.rs`.
use super::*;

#[path = "profile_addition_tests.rs"]
mod addition;

#[test]
fn a_first_device_reads_where_its_setup_stands_up_to_the_pairing() {
    let (mut host, _) = Host::registered(&[("Default", "Person 1")]);
    // The registration changes nothing about the stage: a later mount
    // checks the device again before it pairs.
    assert_eq!(host.stage(), SetupStage::KeysConfirmed);
    // A device that created the account's keys has no join to cancel.
    assert_eq!(host.cancels_join(), JoinCancellation::NothingStaged);

    // A review waits for the device key, then for the confirmation.
    let waiting = host.review();
    let key = host.key_effect(false);
    assert_eq!(
        host.setup_state(),
        SetupState {
            stage: SetupStage::KeysConfirmed,
            busy: true,
            review_waits: false,
            verification_code: None,
        }
    );
    host.give_key(key, DEVICE_KEY);
    host.runs(waiting);
    let reviewed = SetupState {
        stage: SetupStage::KeysConfirmed,
        busy: false,
        review_waits: true,
        verification_code: None,
    };
    assert_eq!(host.setup_state(), reviewed);
    // A cancellation that finds no join leaves the review alone.
    assert_eq!(host.cancels_join(), JoinCancellation::NothingStaged);
    assert_eq!(host.setup_state(), reviewed);
    // Reading the state announced nothing.
    let revisions = host.revisions.len();
    host.setup_state();
    host.quiet();
    assert_eq!(host.revisions.len(), revisions);

    assert_eq!(host.pairs(None).1, Pairing::Paired);
    assert_eq!(host.stage(), SetupStage::Paired);
    assert_eq!(host.cancels_join(), JoinCancellation::Paired);
    // A later mount reads the same from the store.
    host.remount();
    assert_eq!(host.stage(), SetupStage::Paired);
}

#[test]
fn a_join_is_cancelled_before_and_after_its_registration_and_begun_anew() {
    let (mut first, code) = Host::paired();
    let mut second = Host::with_profiles(&[("Default", "Me"), ("Profile 1", "Mine")]);
    second.key = OTHER_DEVICE_KEY;
    first.hands_over(&mut second);
    assert_eq!(second.stage(), SetupStage::NotBegun);
    assert_eq!(second.cancels_join(), JoinCancellation::NothingStaged);

    // A join that sent nothing is cancelled: the service never saw the
    // device, and the store says that the device joins.
    assert_eq!(second.joins(&code).1, Join::Joined);
    assert_eq!(second.stage(), SetupStage::Joined);
    let devices = second.service.devices.clone();
    let revisions = second.revisions.len();
    assert_eq!(
        second.cancels_join(),
        JoinCancellation::Cancelled { registered: false }
    );
    assert!(second.revisions.len() > revisions);
    assert_eq!(second.service.devices, devices);
    assert_eq!(second.stage(), SetupStage::JoinRequired);
    assert_eq!(second.cancels_join(), JoinCancellation::NothingStaged);
    assert_eq!(
        second.registers_device(),
        (Vec::new(), DeviceRegistration::JoinRequired)
    );
    second.remount();
    assert_eq!(second.stage(), SetupStage::JoinRequired);

    // A registration reaches the service, and neither its answer nor the
    // list of the devices after it comes back. The store saw nothing of the
    // device at the service, and the cancellation says no more than that.
    assert_eq!(second.joins(&code).1, Join::Joined);
    let ticket = second
        .runtime
        .submit(
            second.handle,
            Work::RegisterDevice {
                store: second.store,
                name: "Another name".into(),
                platform: "another".into(),
            },
        )
        .unwrap();
    let (token, request) = second.runs_until(REGISTER, 1);
    second.service.answer(&request);
    second.answer(token, HttpAnswer::NoResponse);
    let (token, _) = second.runs_until(DEVICES, 1);
    second.answer(token, HttpAnswer::NoResponse);
    let (_, completion) = second.runs(ticket);
    assert!(
        matches!(
            completion,
            Completion::DeviceRegistration(DeviceRegistration::Unavailable)
        ),
        "{completion:?}"
    );
    assert_eq!(second.service.devices.len(), 2);
    assert_eq!(
        second.cancels_join(),
        JoinCancellation::Cancelled { registered: false }
    );

    // The device joins anew, finds itself at the service and registers
    // nothing. While a step waits, the join is not cancelled.
    assert_eq!(second.joins(&code).1, Join::Joined);
    let (asked, outcome) = second.registers_device();
    assert_eq!(outcome, DeviceRegistration::Registered);
    assert!(!asked.contains(&REGISTER.to_owned()), "{asked:?}");
    assert_eq!(second.service.devices.len(), 2);
    let waiting = second.review();
    let key = second.key_effect(false);
    let cancel = second
        .runtime
        .submit(
            second.handle,
            Work::CancelJoin {
                store: second.store,
            },
        )
        .unwrap();
    assert!(matches!(
        second.event(),
        Event::Completed {
            ticket: answered,
            completion: Completion::JoinCancellation(JoinCancellation::Busy),
        } if answered == cancel
    ));
    second.give_key(key, OTHER_DEVICE_KEY);
    second.runs(waiting);
    assert_eq!(
        second.setup_state(),
        SetupState {
            stage: SetupStage::Joined,
            busy: false,
            review_waits: true,
            verification_code: None,
        }
    );

    // The cancellation of a registered join forgets the review, and the
    // check of the device no longer stands. The service keeps the device.
    assert_eq!(
        second.cancels_join(),
        JoinCancellation::Cancelled { registered: true }
    );
    assert_eq!(second.stage(), SetupStage::JoinRequired);
    // A confirmation finds no check of the device to build on.
    assert_eq!(second.pairs(None), (Vec::new(), Pairing::RegisterDevice));
    assert_eq!(second.service.devices.len(), 2);

    // It joins anew with the device that the service still holds.
    assert_eq!(second.joins(&code).1, Join::Joined);
    let (asked, outcome) = second.registers_device();
    assert_eq!(outcome, DeviceRegistration::Registered, "{asked:?}");
    assert_eq!(second.service.devices.len(), 2);

    // A pairing is staged: the join under it is not cancelled.
    let view = second.views();
    let ticket = second.confirm_with(Host::proposed(&view, &[]));
    let (token, _) = second.runs_until(PROFILE_KEY, 2);
    second.answer(token, HttpAnswer::NoResponse);
    let (_, completion) = second.runs(ticket);
    assert!(
        matches!(completion, Completion::Pairing(Pairing::Unavailable)),
        "{completion:?}"
    );
    assert_eq!(second.setup_state().stage, SetupStage::PairingStaged);
    assert_eq!(second.cancels_join(), JoinCancellation::PairingStaged);
    assert_eq!(second.setup_state().stage, SetupStage::PairingStaged);
    second.remount();
    assert_eq!(second.stage(), SetupStage::PairingStaged);
    // The pairing is cancelled first, then the join.
    assert_eq!(second.cancels(), PairingCancellation::Cancelled);
    assert_eq!(second.stage(), SetupStage::Joined);
    assert_eq!(
        second.cancels_join(),
        JoinCancellation::Cancelled { registered: true }
    );
    assert_eq!(second.stage(), SetupStage::JoinRequired);
    // Neither cancellation stands in the way of a new join.
    assert_eq!(second.joins(&code).1, Join::Joined);
    assert_eq!(second.stage(), SetupStage::Joined);
    assert_eq!(second.registers_device().1, DeviceRegistration::Registered);
    assert_eq!(second.service.devices.len(), 2);

    // The service forgets the device: the join ended, and is none to cancel.
    second.service.devices.truncate(1);
    assert_eq!(
        second.registers_device().1,
        DeviceRegistration::JoinRequired
    );
    assert_eq!(second.stage(), SetupStage::JoinRequired);
    assert_eq!(second.cancels_join(), JoinCancellation::NothingStaged);
    assert_eq!(second.stage(), SetupStage::JoinRequired);
}
