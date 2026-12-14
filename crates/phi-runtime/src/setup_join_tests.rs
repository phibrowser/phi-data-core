//! Joining an account with its recovery code through the runtime: a second
//! device of the account, with a store, a device key and a host of its own,
//! and the services of the first.
use super::*;
use phi_core::keys::open_device_key;

#[path = "setup_approval_tests.rs"]
mod approval;
#[path = "setup_pairing_choice_tests.rs"]
mod choices;
#[path = "setup_cleanup_tests.rs"]
mod cleanup;

const ACCOUNT: &str = "GET /keys/v1/account";
const DEVICES: &str = "GET /keys/v1/devices";
const REGISTER: &str = "POST /keys/v1/devices";
const DOMAIN: &str = "GET /keys/v1/domains/phi";
const NAME: &str = "Second Mac";

fn id_of(key: [u8; 32]) -> String {
    DevicePrivateKey::from_bytes(&key)
        .unwrap()
        .public_key()
        .unwrap()
        .id()
}

fn envelope_of(key: [u8; 32]) -> String {
    format!("GET /keys/v1/devices/{}/envelope", id_of(key))
}

impl Host {
    /// An account that a first device created, registered with and paired.
    /// Returns that device and the recovery code.
    fn paired() -> (Self, String) {
        let (mut first, code) = Host::registered(&[("Default", "Person 1")]);
        first.reviews_nothing();
        let ticket = first.confirm_pairing();
        let (_, completion) = first.runs(ticket);
        assert!(
            matches!(completion, Completion::Pairing(Pairing::Paired)),
            "{completion:?}"
        );
        (first, code)
    }

    /// A second device of the account of `first`: a store, a device key and
    /// a host of its own, with the services that the first device used.
    fn second(first: &mut Host) -> Self {
        let mut host = Host::new();
        host.key = OTHER_DEVICE_KEY;
        host.service = std::mem::take(&mut first.service);
        host.sync = std::mem::take(&mut first.sync);
        host
    }

    fn join(&mut self, code: &str) -> Ticket {
        self.runtime
            .submit(
                self.handle,
                Work::JoinWithRecovery {
                    store: self.store,
                    name: NAME.into(),
                    platform: "macos".into(),
                    code: SecretText::from_utf8(code.as_bytes()).unwrap(),
                },
            )
            .unwrap()
    }

    /// Joins and does everything that the join asks for.
    fn joins(&mut self, code: &str) -> (Vec<String>, Join) {
        let ticket = self.join(code);
        match self.runs(ticket) {
            (asked, Completion::Join(outcome)) => (asked, outcome),
            (_, other) => panic!("{other:?}"),
        }
    }

    /// Registers the device and does everything that the work asks for.
    fn registers_device(&mut self) -> (Vec<String>, DeviceRegistration) {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::RegisterDevice {
                    store: self.store,
                    name: "Another name".into(),
                    platform: "another".into(),
                },
            )
            .unwrap();
        match self.runs(ticket) {
            (asked, Completion::DeviceRegistration(outcome)) => (asked, outcome),
            (_, other) => panic!("{other:?}"),
        }
    }
}

#[test]
fn a_second_device_joins_with_the_recovery_code_and_registers() {
    let (mut first, code) = Host::paired();
    let ark = account_key(&first, &code);
    let mut second = Host::second(&mut first);
    // The account has keys: this device creates none.
    let ticket = second.create_keys();
    let read = second.read_effect();
    second.answer(read, second.service.read());
    assert_eq!(second.account_keys(ticket), AccountKeys::JoinRequired);

    // The join has the host create the device key, reads the account's
    // keys, and stages the registration. Nothing of the account changes.
    let devices = second.service.devices.clone();
    let ticket = second.join(&code);
    let key = second.key_effect(true);
    second.give_key(key, OTHER_DEVICE_KEY);
    let (asked, completion) = second.runs(ticket);
    assert_eq!(asked, [ACCOUNT]);
    assert!(
        matches!(completion, Completion::Join(Join::Joined)),
        "{completion:?}"
    );
    assert_eq!(second.service.devices, devices);
    assert_eq!(second.revisions.len(), 1);
    assert!(second.revision_is_current());

    // The registration: the service does not know the device, so it is
    // registered, with the name of the join, and then checked. The
    // account's data key exists and is only read.
    let domain = second.service.domain.clone();
    let (asked, outcome) = second.registers_device();
    assert_eq!(
        asked,
        [
            "device key",
            DEVICES,
            REGISTER,
            DEVICES,
            envelope_of(OTHER_DEVICE_KEY).as_str(),
            DOMAIN
        ]
    );
    assert_eq!(outcome, DeviceRegistration::Registered);
    assert_eq!(second.service.devices.len(), 2);
    assert_eq!(second.service.domain, domain);
    let registered = &second.service.devices[1];
    assert_eq!(registered["device_key_id"], id_of(OTHER_DEVICE_KEY));
    assert_eq!(registered["name"], NAME);
    assert_eq!(registered["platform"], "macos");
    // The envelope holds the account key of the first device, sealed for
    // the second.
    let sealed = base64::engine::general_purpose::STANDARD
        .decode(registered["ark_envelope"].as_str().unwrap())
        .unwrap();
    let opened = open_device_key(
        &sealed,
        &DevicePrivateKey::from_bytes(&OTHER_DEVICE_KEY).unwrap(),
    )
    .unwrap();
    assert_eq!(opened.expose(), ark.expose());

    // The account holds a Profile of the first device, so the review of
    // the second shows it.
    let ticket = second.review();
    let (_, completion) = second.runs(ticket);
    assert!(
        matches!(
            completion,
            Completion::PairingReview(PairingReview::ChoicesRequired(_))
        ),
        "{completion:?}"
    );
    second.quiet();

    assert_eq!(
        close(&second.runtime, second.handle).report,
        CloseReport::Clean
    );
    // Neither the code nor a key reached a file of the second store.
    for name in ["data.sqlite", "data.sqlite-wal"] {
        if let Ok(bytes) = fs::read(second.account.directory.join(name)) {
            for secret in [&OTHER_DEVICE_KEY, ark.expose()] {
                assert!(!contains(&bytes, secret), "{name}");
            }
            assert!(!contains(&bytes, code.as_bytes()), "{name}");
        }
    }
}

#[test]
fn a_code_that_does_not_open_the_accounts_keys_joins_nothing() {
    let (mut first, code) = Host::paired();
    let mut second = Host::second(&mut first);
    for wrong in [
        foreign_code().expose().to_owned(),
        String::new(),
        "not a code".into(),
    ] {
        let (asked, outcome) = second.joins(&wrong);
        assert_eq!(asked, ["device key", ACCOUNT], "{wrong:?}");
        assert_eq!(outcome, Join::WrongCode, "{wrong:?}");
    }
    assert!(second.revisions.is_empty());
    // Nothing is staged: the device has nothing to register.
    let (asked, outcome) = second.registers_device();
    assert!(asked.is_empty());
    assert_eq!(outcome, DeviceRegistration::NothingToRegister);
    // The right code joins, in the spelling that the recovery decoder
    // takes.
    let spelled = code.to_lowercase().replace('-', " ");
    assert_eq!(second.joins(&spelled).1, Join::Joined);
    assert_eq!(second.revisions.len(), 1);
    // The join again reads the account's keys again and stages nothing
    // more; a wrong code is told also then.
    assert_eq!(
        second.joins(&code),
        (
            vec!["device key".to_owned(), ACCOUNT.to_owned()],
            Join::Joined
        )
    );
    assert_eq!(second.joins(foreign_code().expose()).1, Join::WrongCode);
    assert_eq!(second.revisions.len(), 1);
    assert_eq!(second.service.devices.len(), 1);
    // The staged join registers.
    assert_eq!(second.registers_device().1, DeviceRegistration::Registered);
    assert_eq!(second.service.devices.len(), 2);
}

/// A secret store that cannot be read or written now (ABI 1.67): the join
/// creates no key, asks the service nothing and stages nothing, and the
/// same join sent again with the store readable joins.
#[test]
fn a_join_whose_secret_store_cannot_be_read_stages_nothing_and_can_be_sent_again() {
    let (mut first, code) = Host::paired();
    let mut second = Host::second(&mut first);
    let devices = second.service.devices.clone();
    let ticket = second.join(&code);
    let key = second.key_effect(true);
    second.key_unavailable(key);
    assert!(matches!(
        second.event(),
        Event::Completed {
            ticket: answered,
            completion: Completion::Join(Join::DeviceKeyUnavailable),
        } if answered == ticket
    ));
    second.quiet();
    assert!(second.revisions.is_empty());
    assert_eq!(second.service.devices, devices);
    // Nothing is staged: the device has nothing to register.
    let (asked, outcome) = second.registers_device();
    assert!(asked.is_empty());
    assert_eq!(outcome, DeviceRegistration::NothingToRegister);
    let ticket = second.join(&code);
    let key = second.key_effect(true);
    second.give_key(key, OTHER_DEVICE_KEY);
    let (asked, completion) = second.runs(ticket);
    assert_eq!(asked, [ACCOUNT]);
    assert!(
        matches!(completion, Completion::Join(Join::Joined)),
        "{completion:?}"
    );
    assert_eq!(second.revisions.len(), 1);
}

#[test]
fn a_store_joins_only_an_account_that_has_keys_and_that_it_has_no_way_into() {
    // An account without keys, and answers that bring no keys.
    let mut host = Host::new();
    let code = foreign_code();
    assert_eq!(
        host.joins(code.expose()),
        (
            vec!["device key".to_owned(), ACCOUNT.to_owned()],
            Join::NoAccountKeys
        )
    );
    for (answer, expected) in [
        (response(401, b"{}"), Join::NotSignedIn),
        (response(500, b"{}"), Join::Unavailable),
        (response(200, b"<html>"), Join::Unavailable),
        (HttpAnswer::NoResponse, Join::Unavailable),
    ] {
        let ticket = host.join(code.expose());
        let key = host.key_effect(true);
        host.give_key(key, DEVICE_KEY);
        let read = host.read_effect();
        host.answer(read, answer);
        match host.event() {
            Event::Completed {
                ticket: answered,
                completion: Completion::Join(outcome),
            } if answered == ticket => assert_eq!(outcome, expected),
            other => panic!("{other:?}"),
        }
    }
    // A host that can keep no key.
    let ticket = host.join(code.expose());
    let key = host.key_effect(true);
    host.no_key(key);
    assert!(matches!(
        host.event(),
        Event::Completed {
            ticket: answered,
            completion: Completion::Join(Join::DeviceKeyMissing),
        } if answered == ticket
    ));
    // Another store, and one step at a time.
    let ticket = host
        .runtime
        .submit(
            host.handle,
            Work::JoinWithRecovery {
                store: StoreId::from_bytes([7; 16]),
                name: NAME.into(),
                platform: "macos".into(),
                code: foreign_code(),
            },
        )
        .unwrap();
    assert!(matches!(
        host.event(),
        Event::Completed {
            ticket: answered,
            completion: Completion::Failed(data::Error::StaleSession),
        } if answered == ticket
    ));
    let waiting = host.join(code.expose());
    let key = host.key_effect(true);
    let second = host.join(code.expose());
    assert!(matches!(
        host.event(),
        Event::Completed {
            ticket: answered,
            completion: Completion::Join(Join::Busy),
        } if answered == second
    ));
    // A close ends a join that waits as cancelled: it wrote nothing.
    host.give_key(key, DEVICE_KEY);
    let _read = host.read_effect();
    let undelivered = host.remount();
    assert!(
        undelivered.iter().any(|event| matches!(
            event,
            Event::Completed {
                ticket,
                completion: Completion::Cancelled,
            } if *ticket == waiting
        )),
        "{undelivered:?}"
    );
    host.quiet();
    assert!(host.revisions.is_empty());

    // The device that created the account's keys and is registered with
    // them has a way in that has not ended. Before and after its pairing it
    // does not join: the host is asked for its key and no more.
    let (mut first, code) = Host::registered(&[("Default", "Person 1")]);
    assert_eq!(
        first.joins(&code),
        (vec!["device key".to_owned()], Join::NotJoinable)
    );
    // The join withdrew the check of the device in the Store.
    first.check_device();
    first.reviews_nothing();
    let ticket = first.confirm_pairing();
    let (_, completion) = first.runs(ticket);
    assert!(matches!(completion, Completion::Pairing(Pairing::Paired)));
    assert_eq!(
        first.joins(&code),
        (vec!["device key".to_owned()], Join::NotJoinable)
    );
}

#[test]
fn a_device_whose_own_keys_lost_to_another_device_joins() {
    // Two devices begin to create the account's keys. The first one wins.
    let mut first = Host::new();
    let mut second = Host::new();
    second.key = OTHER_DEVICE_KEY;
    let lost = second.code();
    let code = first.code();
    let ticket = first.confirm_with_key(&code);
    first.serves_create();
    assert_eq!(first.recovery(ticket), Recovery::Confirmed);
    second.service = std::mem::take(&mut first.service);
    let ticket = second.confirm_with_key(&lost);
    assert_eq!(second.serve(), "PUT /keys/v1/account");
    assert_eq!(second.serve(), ACCOUNT);
    assert_eq!(second.recovery(ticket), Recovery::JoinRequired);
    assert_eq!(
        second.registers_device(),
        (Vec::new(), DeviceRegistration::JoinRequired)
    );
    assert_eq!(second.stage(), SetupStage::JoinRequired);
    // Its own code opens nothing of the account; the first device's does.
    assert_eq!(second.joins(&lost).1, Join::WrongCode);
    assert_eq!(second.stage(), SetupStage::JoinRequired);
    assert_eq!(second.joins(&code).1, Join::Joined);
    assert_eq!(second.stage(), SetupStage::Joined);
    let (asked, outcome) = second.registers_device();
    assert_eq!(asked[..3], ["device key", DEVICES, REGISTER]);
    assert_eq!(outcome, DeviceRegistration::Registered);
    assert_eq!(second.service.devices.len(), 1);
    assert_eq!(
        second.service.devices[0]["device_key_id"],
        id_of(OTHER_DEVICE_KEY)
    );
}

#[test]
fn a_join_goes_on_in_a_later_mount_with_the_device_key_that_it_was_staged_for() {
    let (mut first, code) = Host::paired();
    let mut second = Host::second(&mut first);
    assert_eq!(second.joins(&code).1, Join::Joined);
    second.remount();
    assert_eq!(second.stage(), SetupStage::Joined);
    // Another device key does not continue the join, and does not register.
    second.key = DEVICE_KEY;
    assert_eq!(
        second.joins(&code),
        (vec!["device key".to_owned()], Join::DeviceKeyChanged)
    );
    assert_eq!(
        second.registers_device(),
        (
            vec!["device key".to_owned()],
            DeviceRegistration::DeviceKeyChanged
        )
    );
    second.key = OTHER_DEVICE_KEY;
    // The join again stages nothing more, and the registration goes on.
    assert_eq!(second.joins(&code).1, Join::Joined);
    assert!(second.revisions.is_empty());
    let (asked, outcome) = second.registers_device();
    assert_eq!(
        asked,
        [
            "device key",
            DEVICES,
            REGISTER,
            DEVICES,
            envelope_of(OTHER_DEVICE_KEY).as_str(),
            DOMAIN
        ]
    );
    assert_eq!(outcome, DeviceRegistration::Registered);
    // A later mount only checks the device.
    second.remount();
    let (asked, outcome) = second.registers_device();
    assert_eq!(
        asked,
        [
            "device key",
            DEVICES,
            envelope_of(OTHER_DEVICE_KEY).as_str(),
            DOMAIN
        ]
    );
    assert_eq!(outcome, DeviceRegistration::Registered);
    assert_eq!(second.service.devices.len(), 2);

    // The service revokes the joined device: it is not registered again by
    // itself, in this mount or the next.
    second.service.devices[1]["status"] = "revoked".into();
    assert_eq!(
        second.registers_device(),
        (
            vec!["device key".to_owned(), DEVICES.to_owned()],
            DeviceRegistration::Revoked
        )
    );
    second.remount();
    assert_eq!(
        second.registers_device(),
        (Vec::new(), DeviceRegistration::Revoked)
    );
    assert_eq!(second.service.devices.len(), 2);
    // The setup says so, and a join that ended is none to cancel.
    assert_eq!(second.stage(), SetupStage::Revoked);
    assert_eq!(second.cancels_join(), JoinCancellation::NothingStaged);
    assert_eq!(second.stage(), SetupStage::Revoked);
    // A join that ended does not stand in the way of a new one, which the
    // Store stages. The service still holds the device as revoked, so the
    // new join does not register either: such a device needs a new key.
    assert_eq!(
        second.joins(&code),
        (
            vec!["device key".to_owned(), ACCOUNT.to_owned()],
            Join::Joined
        )
    );
    assert_eq!(
        second.registers_device(),
        (
            vec!["device key".to_owned(), DEVICES.to_owned()],
            DeviceRegistration::Revoked
        )
    );
    assert_eq!(second.service.devices.len(), 2);
}

#[test]
fn a_device_that_the_service_forgot_joins_again_with_the_recovery_code() {
    // The device that created the account's keys registered. The service
    // then forgets it: its registration ends, in this mount and the next.
    let (mut host, code) = Host::registered(&[("Default", "Person 1")]);
    host.service.devices.clear();
    assert_eq!(
        host.registers_device(),
        (
            vec!["device key".to_owned(), DEVICES.to_owned()],
            DeviceRegistration::JoinRequired
        )
    );
    host.remount();
    assert_eq!(
        host.registers_device(),
        (
            vec!["device key".to_owned()],
            DeviceRegistration::JoinRequired
        )
    );
    // The keys are of this device's making, and its registration ended:
    // the setup says that it joins, not that it registers.
    assert_eq!(host.stage(), SetupStage::JoinRequired);
    // Its way in ended, so it joins with the code of the keys that it
    // created, and registers anew under the name of the join. The account's
    // data key is the one that it had.
    let domain = host.service.domain.clone();
    assert_eq!(
        host.joins(&code),
        (
            vec!["device key".to_owned(), ACCOUNT.to_owned()],
            Join::Joined
        )
    );
    let (asked, outcome) = host.registers_device();
    assert_eq!(
        asked,
        [
            "device key",
            DEVICES,
            REGISTER,
            DEVICES,
            envelope_of(DEVICE_KEY).as_str(),
            DOMAIN
        ]
    );
    assert_eq!(outcome, DeviceRegistration::Registered);
    assert_eq!(host.service.devices.len(), 1);
    assert_eq!(host.service.devices[0]["name"], NAME);
    assert_eq!(host.service.domain, domain);
}

#[test]
fn a_joined_device_is_the_one_that_its_list_of_devices_marks() {
    // ABI 1.42: the list of the account's devices on the second device
    // marks the device of its join, not the first device that created the
    // account's keys; the first device's list marks the first one.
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
    let marked = |host: &mut Host| {
        let ticket = host
            .runtime
            .submit(host.handle, Work::ListDevices { store: host.store })
            .unwrap();
        match host.runs(ticket) {
            (asked, Completion::AccountDevices(AccountDevices::Listed(devices))) => {
                assert_eq!(asked, [DEVICES]);
                devices
                    .into_iter()
                    .map(|device| (device.id, device.this_device))
                    .collect::<Vec<_>>()
            }
            (_, other) => panic!("{other:?}"),
        }
    };
    assert_eq!(
        marked(&mut second),
        [(id_of(DEVICE_KEY), false), (id_of(OTHER_DEVICE_KEY), true)]
    );
    first.service = std::mem::take(&mut second.service);
    assert_eq!(
        marked(&mut first),
        [(id_of(DEVICE_KEY), true), (id_of(OTHER_DEVICE_KEY), false)]
    );
}
