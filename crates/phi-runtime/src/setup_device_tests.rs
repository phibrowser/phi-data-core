//! The registration of a device through the runtime, with the synthetic host
//! and the synthetic key service of the setup witnesses.
use super::*;
use phi_core::keys::{SymmetricKey, open_device_key, profiles};

const NAME: &str = "Büro Mac";
const PLATFORM: &str = "macos";
const DEVICES: &str = "GET /keys/v1/devices";
const REGISTER: &str = "POST /keys/v1/devices";
const DOMAIN: &str = "GET /keys/v1/domains/phi";
const CREATE_DOMAIN: &str = "PUT /keys/v1/domains/phi";

fn standard(text: &serde_json::Value) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(text.as_str().unwrap())
        .unwrap()
}

fn public_key(key: [u8; 32]) -> phi_core::keys::DevicePublicKey {
    DevicePrivateKey::from_bytes(&key)
        .unwrap()
        .public_key()
        .unwrap()
}

/// The ID of the synthetic device, and the read of its envelope.
fn device_id() -> String {
    public_key(DEVICE_KEY).id()
}

fn envelope() -> String {
    format!("GET /keys/v1/devices/{}/envelope", device_id())
}

/// A device as the service lists it.
fn listed(id: &str, key: [u8; 32], status: &str) -> serde_json::Value {
    serde_json::json!({
        "device_key_id": id,
        "public_key": base64::engine::general_purpose::STANDARD.encode(public_key(key).as_bytes()),
        "status": status,
    })
}

/// The registration that the service took, the reads that prove it and the
/// first data key of the account.
fn first_registration() -> Vec<String> {
    [
        DEVICES,
        REGISTER,
        DEVICES,
        &envelope(),
        DOMAIN,
        CREATE_DOMAIN,
        DOMAIN,
    ]
    .map(str::to_owned)
    .to_vec()
}

impl Host {
    /// An account whose keys this device created and confirmed. Returns the
    /// recovery code.
    fn with_keys() -> (Self, String) {
        let mut host = Host::new();
        let code = host.code();
        let ticket = host.confirm_with_key(&code);
        host.serves_create();
        assert_eq!(host.recovery(ticket), Recovery::Confirmed);
        (host, code)
    }

    /// The account key, as the recovery code opens it from what the service
    /// holds.
    fn account_key(&self, code: &str) -> SymmetricKey {
        let account = self.service.account.as_ref().unwrap();
        let key = recovery::derive_key(
            &recovery::decode(code).unwrap(),
            &standard(&account["recovery_salt"]),
        )
        .unwrap();
        open_symmetric_key(&standard(&account["recovery_ark_envelope"]), &key).unwrap()
    }

    fn register_as(&mut self, name: &str, platform: &str) -> Ticket {
        self.runtime
            .submit(
                self.handle,
                Work::RegisterDevice {
                    store: self.store,
                    name: name.into(),
                    platform: platform.into(),
                },
            )
            .unwrap()
    }

    /// Sends the registration and answers the device key.
    fn register(&mut self) -> Ticket {
        let ticket = self.register_as(NAME, PLATFORM);
        let key = self.key_effect(false);
        self.give_key(key, DEVICE_KEY);
        ticket
    }

    fn registration(&mut self, ticket: Ticket) -> DeviceRegistration {
        match self.event() {
            Event::Completed {
                ticket: answered,
                completion: Completion::DeviceRegistration(outcome),
            } if answered == ticket => outcome,
            other => panic!("{other:?}"),
        }
    }

    /// Answers every request as the service does until the work ends, and
    /// tells the requests in their order.
    fn registers(&mut self, ticket: Ticket) -> (Vec<String>, DeviceRegistration) {
        let mut requests = Vec::new();
        loop {
            match self.event() {
                Event::Effect {
                    token,
                    effect: Effect::Http(request),
                } => {
                    let answer = self.service.answer(&request);
                    self.answer(token, answer);
                    requests.push(Self::named(&request));
                }
                Event::Completed {
                    ticket: answered,
                    completion: Completion::DeviceRegistration(outcome),
                } if answered == ticket => return (requests, outcome),
                other => panic!("{other:?}"),
            }
        }
    }

    /// The next request is this one, and it gets this answer.
    fn answers(&mut self, expected: &str, answer: HttpAnswer) -> http::Request {
        let (token, request) = self.request();
        assert_eq!(Self::named(&request), expected);
        self.answer(token, answer);
        request
    }

    /// The next request is this one, and the service answers it.
    fn serves(&mut self, expected: &str) -> http::Request {
        let (token, request) = self.request();
        assert_eq!(Self::named(&request), expected);
        let answer = self.service.answer(&request);
        self.answer(token, answer);
        request
    }
}

fn json(request: &http::Request) -> serde_json::Value {
    match &request.body {
        Some(Body::Json(body)) => serde_json::from_slice(body).unwrap(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_device_is_registered_checked_afresh_and_reads_the_accounts_data_key() {
    let (mut host, code) = Host::with_keys();
    let ark = host.account_key(&code);
    let announced = host.revisions.len();
    let ticket = host.register();
    // The service does not know the device, so it is registered.
    host.serves(DEVICES);
    let registration = host.serves(REGISTER);
    let body = json(&registration);
    assert_eq!(body["device_key_id"], device_id());
    assert_eq!(
        standard(&body["public_key"]),
        public_key(DEVICE_KEY).as_bytes()
    );
    assert_eq!(body["name"], NAME);
    assert_eq!(body["platform"], PLATFORM);
    assert_eq!(body.as_object().unwrap().len(), 5);
    // The envelope holds the account key that the recovery code opens,
    // sealed for this device.
    let sealed = standard(&body["ark_envelope"]);
    let opened =
        open_device_key(&sealed, &DevicePrivateKey::from_bytes(&DEVICE_KEY).unwrap()).unwrap();
    assert_eq!(opened.expose(), ark.expose());
    // An acknowledgement proves nothing: the list and the envelope are read,
    // and then the data key, which the account does not have yet.
    let (requests, outcome) = host.registers(ticket);
    assert_eq!(requests, first_registration()[2..]);
    assert_eq!(outcome, DeviceRegistration::Registered);
    // The data key that the service holds is sealed with the account key.
    let held = base64::engine::general_purpose::STANDARD
        .decode(host.service.domain.as_ref().unwrap())
        .unwrap();
    let payload = profiles::Payload::open(&held, &ark).unwrap();
    assert_eq!((payload.name(), payload.is_default()), ("phi", None));
    let data_key = *payload.key().expose();
    assert!(host.revisions.len() > announced);
    assert!(host.revision_is_current());

    // The work again checks the device again and writes nothing.
    let held = (host.service.devices.clone(), host.service.domain.clone());
    let ticket = host.register();
    let (requests, outcome) = host.registers(ticket);
    assert_eq!(requests, [DEVICES, envelope().as_str(), DOMAIN]);
    assert_eq!(outcome, DeviceRegistration::Registered);
    assert_eq!(
        (host.service.devices.clone(), host.service.domain.clone()),
        held
    );
    host.quiet();
    // Nothing is paired, so there is nothing to unlock yet.
    let ticket = host
        .runtime
        .submit(host.handle, Work::Unlock { store: host.store })
        .unwrap();
    assert!(matches!(
        host.event(),
        Event::Completed {
            ticket: answered,
            completion: Completion::Unlock(UnlockStart::NotEnrolled),
        } if answered == ticket
    ));

    assert_eq!(close(&host.runtime, host.handle).report, CloseReport::Clean);
    // No key reached a file of the store.
    for name in ["data.sqlite", "data.sqlite-wal"] {
        if let Ok(bytes) = fs::read(host.account.directory.join(name)) {
            for secret in [&DEVICE_KEY, ark.expose(), &data_key] {
                assert!(!contains(&bytes, secret), "{name}");
            }
            assert!(!contains(&bytes, code.as_bytes()), "{name}");
        }
    }
}

#[test]
fn a_later_mount_checks_the_device_again_and_registers_nothing() {
    let (mut host, _) = Host::with_keys();
    let ticket = host.register();
    assert_eq!(
        host.registers(ticket),
        (first_registration(), DeviceRegistration::Registered)
    );
    let held = host.service.devices.clone();
    let domain = host.service.domain.clone();
    host.remount();
    // What the earlier mount proved is gone with it. The device is read
    // again, with its envelope and the data key, and nothing is written.
    // Another name does not change the registration.
    let ticket = host.register_as("Another name", "another");
    let key = host.key_effect(false);
    host.give_key(key, DEVICE_KEY);
    let (requests, outcome) = host.registers(ticket);
    assert_eq!(requests, [DEVICES, envelope().as_str(), DOMAIN]);
    assert_eq!(outcome, DeviceRegistration::Registered);
    assert_eq!(host.service.devices, held);
    assert_eq!(host.service.devices[0]["name"], NAME);
    assert_eq!(host.service.domain, domain);
    host.quiet();
}

#[test]
fn nothing_is_registered_before_the_accounts_keys_are_confirmed() {
    let mut host = Host::new();
    // No keys, and keys that only wait in memory: the host is not asked.
    let ticket = host.register_as(NAME, PLATFORM);
    assert_eq!(
        host.registration(ticket),
        DeviceRegistration::NothingToRegister
    );
    let code = host.code();
    let ticket = host.register_as(NAME, PLATFORM);
    assert_eq!(
        host.registration(ticket),
        DeviceRegistration::NothingToRegister
    );
    // A creation whose create has no answer is not confirmed.
    let ticket = host.confirm_with_key(&code);
    let (create, _) = host.create_effect();
    host.answer(create, HttpAnswer::NoResponse);
    let read = host.read_effect();
    host.answer(read, HttpAnswer::NoResponse);
    assert_eq!(host.recovery(ticket), Recovery::Unavailable);
    let ticket = host.register_as(NAME, PLATFORM);
    assert_eq!(
        host.registration(ticket),
        DeviceRegistration::ConfirmRecovery
    );
    host.quiet();
    assert!(host.service.devices.is_empty());

    // Keys that another device created: this device joins.
    let mut host = Host::new();
    let code = host.code();
    host.service = Service::foreign();
    let ticket = host.confirm_with_key(&code);
    assert_eq!(host.serve(), "PUT /keys/v1/account");
    assert_eq!(host.serve(), "GET /keys/v1/account");
    assert_eq!(host.recovery(ticket), Recovery::JoinRequired);
    let ticket = host.register_as(NAME, PLATFORM);
    assert_eq!(host.registration(ticket), DeviceRegistration::JoinRequired);
    host.quiet();

    // A work for another store is refused, and one step runs at a time.
    let (mut host, _) = Host::with_keys();
    let ticket = host
        .runtime
        .submit(
            host.handle,
            Work::RegisterDevice {
                store: StoreId::from_bytes([7; 16]),
                name: NAME.into(),
                platform: PLATFORM.into(),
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
    let waiting = host.register_as(NAME, PLATFORM);
    let key = host.key_effect(false);
    let second = host.register_as(NAME, PLATFORM);
    assert_eq!(host.registration(second), DeviceRegistration::Busy);
    let third = host.create_keys();
    assert_eq!(host.account_keys(third), AccountKeys::Busy);
    host.give_key(key, DEVICE_KEY);
    assert_eq!(
        host.registers(waiting),
        (first_registration(), DeviceRegistration::Registered)
    );
}

#[test]
fn a_device_that_the_service_refuses_is_never_registered_again_by_itself() {
    // The service holds the device as revoked.
    let (mut host, _) = Host::with_keys();
    host.service.devices = vec![listed(&device_id(), DEVICE_KEY, "revoked")];
    let ticket = host.register();
    assert_eq!(
        host.registers(ticket),
        (vec![DEVICES.to_owned()], DeviceRegistration::Revoked)
    );
    // The Store keeps that: no later work asks the service, in this mount
    // or in the next.
    for remount in [false, true] {
        if remount {
            host.remount();
        }
        let ticket = host.register();
        assert_eq!(host.registration(ticket), DeviceRegistration::Revoked);
        // The keys are of this device's making, and the setup says that the
        // device was revoked, not that it registers.
        assert_eq!(host.stage(), SetupStage::Revoked);
        host.quiet();
    }

    // The service holds another key under the name of this device.
    let (mut host, _) = Host::with_keys();
    host.service.devices = vec![listed(&device_id(), OTHER_DEVICE_KEY, "active")];
    let ticket = host.register();
    assert_eq!(
        host.registers(ticket),
        (vec![DEVICES.to_owned()], DeviceRegistration::JoinRequired)
    );
    let ticket = host.register();
    assert_eq!(host.registration(ticket), DeviceRegistration::JoinRequired);
    host.quiet();

    // The service refuses the registration with a reason.
    for (status, reason, expected) in [
        (409, "public_key_mismatch", DeviceRegistration::JoinRequired),
        (409, "device_revoked", DeviceRegistration::Revoked),
        (400, "invalid_request", DeviceRegistration::JoinRequired),
    ] {
        let (mut host, _) = Host::with_keys();
        let ticket = host.register();
        host.serves(DEVICES);
        let refusal = format!(r#"{{"code":"{reason}","message":"no"}}"#);
        host.answers(REGISTER, response(status, refusal.as_bytes()));
        assert_eq!(host.registration(ticket), expected, "{reason}");
        assert!(host.service.devices.is_empty());
        let ticket = host.register();
        assert_eq!(host.registration(ticket), expected, "{reason}");
        host.quiet();
    }

    // The service holds an envelope for the device that its key does not
    // open: the work fails, and nothing is trusted.
    let (mut host, _) = Host::with_keys();
    let mut held = listed(&device_id(), DEVICE_KEY, "active");
    held["ark_envelope"] = base64::engine::general_purpose::STANDARD
        .encode([1; 81])
        .into();
    host.service.devices = vec![held];
    let ticket = host.register();
    host.serves(DEVICES);
    host.serves(&envelope());
    assert!(matches!(
        host.event(),
        Event::Completed {
            ticket: answered,
            completion: Completion::Failed(data::Error::Key(_)),
        } if answered == ticket
    ));
    assert!(host.service.domain.is_none());
}

#[test]
fn answers_that_settle_nothing_end_the_work_and_the_next_one_goes_on() {
    // The list of the devices.
    let (mut host, _) = Host::with_keys();
    let twice = serde_json::to_vec(&serde_json::json!([
        listed(&device_id(), DEVICE_KEY, "active"),
        listed(&device_id(), DEVICE_KEY, "active"),
    ]))
    .unwrap();
    for (answer, expected) in [
        (response(401, b"{}"), DeviceRegistration::NotSignedIn),
        (response(500, b"{}"), DeviceRegistration::Unavailable),
        (HttpAnswer::NoResponse, DeviceRegistration::Unavailable),
        (response(200, b"<html>"), DeviceRegistration::Unavailable),
        // A list that names this device twice proves nothing.
        (response(200, &twice), DeviceRegistration::Unavailable),
    ] {
        let ticket = host.register();
        host.answers(DEVICES, answer);
        assert_eq!(host.registration(ticket), expected);
    }
    // A registration without an answer that the service took: the list
    // shows the device, and the work goes on.
    let ticket = host.register();
    host.serves(DEVICES);
    let (token, first) = host.request();
    assert_eq!(Host::named(&first), REGISTER);
    host.service.answer(&first);
    host.answer(token, HttpAnswer::NoResponse);
    let (requests, outcome) = host.registers(ticket);
    assert_eq!(requests, first_registration()[2..]);
    assert_eq!(outcome, DeviceRegistration::Registered);

    // A registration that never arrived is sent once more with the same
    // bytes. After two the work ends, and the next one tries again.
    let (mut host, _) = Host::with_keys();
    let ticket = host.register();
    host.serves(DEVICES);
    let first = host.answers(REGISTER, response(503, b""));
    host.serves(DEVICES);
    let second = host.answers(REGISTER, HttpAnswer::NoResponse);
    assert_eq!(first, second);
    host.serves(DEVICES);
    assert_eq!(host.registration(ticket), DeviceRegistration::Unavailable);
    let ticket = host.register();
    host.serves(DEVICES);
    // A refused token is no answer about the device.
    let third = host.answers(REGISTER, response(401, b"{}"));
    assert_eq!(first, third);
    assert_eq!(host.registration(ticket), DeviceRegistration::NotSignedIn);
    let ticket = host.register();
    assert_eq!(
        host.registers(ticket),
        (first_registration(), DeviceRegistration::Registered)
    );
    assert_eq!(host.service.devices.len(), 1);

    // The service lists the device and has no envelope for it: the list
    // is read again, and the envelope is registered.
    let (mut host, _) = Host::with_keys();
    host.service.devices = vec![listed(&device_id(), DEVICE_KEY, "active")];
    let ticket = host.register();
    let (requests, outcome) = host.registers(ticket);
    assert_eq!(
        requests,
        [
            DEVICES,
            envelope().as_str(),
            DEVICES,
            REGISTER,
            DEVICES,
            envelope().as_str(),
            DOMAIN,
            CREATE_DOMAIN,
            DOMAIN,
        ]
    );
    assert_eq!(outcome, DeviceRegistration::Registered);

    // The read of the envelope.
    let (mut host, _) = Host::with_keys();
    for (answer, expected) in [
        (response(401, b"{}"), DeviceRegistration::NotSignedIn),
        (HttpAnswer::NoResponse, DeviceRegistration::Unavailable),
    ] {
        let ticket = host.register();
        if host.service.devices.is_empty() {
            host.serves(DEVICES);
            host.serves(REGISTER);
        }
        host.serves(DEVICES);
        host.answers(&envelope(), answer);
        assert_eq!(host.registration(ticket), expected);
    }
    assert!(host.service.domain.is_none());
}

#[test]
fn the_accounts_data_key_is_created_once_and_never_replaced() {
    // Another device creates the data key between the read and the create.
    let (mut host, code) = Host::with_keys();
    let ark = host.account_key(&code);
    let other = profiles::seal(
        &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
        "phi",
        None,
        &ark,
    )
    .unwrap();
    let other = base64::engine::general_purpose::STANDARD.encode(other);
    let ticket = host.register();
    for expected in [DEVICES, REGISTER, DEVICES, envelope().as_str(), DOMAIN] {
        host.serves(expected);
    }
    host.service.domain = Some(other.clone());
    let (requests, outcome) = host.registers(ticket);
    // The create is refused, the key is read again, and the other device's
    // key is the account's.
    assert_eq!(requests, [CREATE_DOMAIN, DOMAIN]);
    assert_eq!(outcome, DeviceRegistration::Registered);
    assert_eq!(host.service.domain, Some(other));

    // A create that never arrived is sent once more with the same bytes.
    // After two the work ends, and the next one sends the same key again.
    let (mut host, _) = Host::with_keys();
    let ticket = host.register();
    for expected in [DEVICES, REGISTER, DEVICES, envelope().as_str(), DOMAIN] {
        host.serves(expected);
    }
    let first = host.answers(CREATE_DOMAIN, response(503, b""));
    host.serves(DOMAIN);
    let second = host.answers(CREATE_DOMAIN, HttpAnswer::NoResponse);
    assert_eq!(first, second);
    host.serves(DOMAIN);
    assert_eq!(host.registration(ticket), DeviceRegistration::Unavailable);
    // A refused token on the read of the key withdraws what was proved of
    // the device: the next work checks the device again.
    let ticket = host.register();
    host.serves(DEVICES);
    host.serves(&envelope());
    host.answers(DOMAIN, response(401, b"{}"));
    assert_eq!(host.registration(ticket), DeviceRegistration::NotSignedIn);
    let ticket = host.register();
    for expected in [DEVICES, envelope().as_str(), DOMAIN] {
        host.serves(expected);
    }
    let third = host.serves(CREATE_DOMAIN);
    assert_eq!(first, third);
    host.serves(DOMAIN);
    assert_eq!(host.registration(ticket), DeviceRegistration::Registered);
    assert_eq!(
        json(&first)["domain_key_envelope"],
        host.service.domain.clone().unwrap()
    );

    // A create whose answer was lost: the read shows the key.
    let (mut host, _) = Host::with_keys();
    let ticket = host.register();
    for expected in [DEVICES, REGISTER, DEVICES, envelope().as_str(), DOMAIN] {
        host.serves(expected);
    }
    let (token, create) = host.request();
    assert_eq!(Host::named(&create), CREATE_DOMAIN);
    host.service.answer(&create);
    host.answer(token, HttpAnswer::NoResponse);
    host.serves(DOMAIN);
    assert_eq!(host.registration(ticket), DeviceRegistration::Registered);
    // A refused token on the create.
    let (mut host, _) = Host::with_keys();
    let ticket = host.register();
    for expected in [DEVICES, REGISTER, DEVICES, envelope().as_str(), DOMAIN] {
        host.serves(expected);
    }
    host.answers(CREATE_DOMAIN, response(401, b"{}"));
    assert_eq!(host.registration(ticket), DeviceRegistration::NotSignedIn);
    assert!(host.service.domain.is_none());
}

#[test]
fn a_device_registers_only_with_the_key_that_the_accounts_keys_were_made_for() {
    let (mut host, _) = Host::with_keys();
    let ticket = host.register_as(NAME, PLATFORM);
    let key = host.key_effect(false);
    host.no_key(key);
    assert_eq!(
        host.registration(ticket),
        DeviceRegistration::DeviceKeyMissing
    );
    // A secret store that cannot be read now (ABI 1.67) has its own answer.
    let ticket = host.register_as(NAME, PLATFORM);
    let key = host.key_effect(false);
    host.key_unavailable(key);
    assert_eq!(
        host.registration(ticket),
        DeviceRegistration::DeviceKeyUnavailable
    );
    let ticket = host.register_as(NAME, PLATFORM);
    let key = host.key_effect(false);
    host.give_key(key, OTHER_DEVICE_KEY);
    assert_eq!(
        host.registration(ticket),
        DeviceRegistration::DeviceKeyChanged
    );
    host.quiet();
    assert!(host.service.devices.is_empty());
    let ticket = host.register();
    assert_eq!(
        host.registers(ticket),
        (first_registration(), DeviceRegistration::Registered)
    );
}

#[test]
fn a_close_ends_a_registration_that_waits_and_the_next_mount_goes_on() {
    // Before anything was written.
    let (mut host, _) = Host::with_keys();
    let waiting = host.register_as(NAME, PLATFORM);
    let _key = host.key_effect(false);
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
    // While the registration has no answer. The service took it.
    let waiting = host.register();
    host.serves(DEVICES);
    let (_token, registration) = host.request();
    assert_eq!(Host::named(&registration), REGISTER);
    host.service.answer(&registration);
    let undelivered = host.remount();
    assert!(
        undelivered.iter().any(|event| matches!(
            event,
            Event::Completed {
                ticket,
                completion: Completion::DeviceRegistration(DeviceRegistration::Unavailable),
            } if *ticket == waiting
        )),
        "{undelivered:?}"
    );
    // The next mount reads what the service holds and registers nothing
    // again.
    let ticket = host.register();
    let (requests, outcome) = host.registers(ticket);
    assert_eq!(
        requests,
        [DEVICES, envelope().as_str(), DOMAIN, CREATE_DOMAIN, DOMAIN]
    );
    assert_eq!(outcome, DeviceRegistration::Registered);
    assert_eq!(host.service.devices.len(), 1);
}

impl Host {
    /// Asks for the account's list of devices.
    fn list_devices(&mut self) -> Ticket {
        self.runtime
            .submit(self.handle, Work::ListDevices { store: self.store })
            .unwrap()
    }

    /// The answer to the list, which is the next ordered event.
    fn devices(&mut self, ticket: Ticket) -> AccountDevices {
        match self.event() {
            Event::Completed {
                ticket: answered,
                completion: Completion::AccountDevices(answer),
            } if answered == ticket => answer,
            other => panic!("{other:?}"),
        }
    }

    /// Lists the devices with the service's answer, and checks that the
    /// work changed nothing.
    fn listed_devices(&mut self) -> AccountDevices {
        let revisions = self.revisions.len();
        let held = (self.service.devices.clone(), self.service.domain.clone());
        let ticket = self.list_devices();
        self.serves(DEVICES);
        let answer = self.devices(ticket);
        assert_eq!(self.revisions.len(), revisions, "the list writes nothing");
        assert_eq!(
            (self.service.devices.clone(), self.service.domain.clone()),
            held
        );
        answer
    }
}

/// A device that the service holds beside this one.
fn other_device(status: &str, revoked_at: Option<&str>) -> serde_json::Value {
    let mut device = listed("b3RoZXItZGV2aWNlLWlk", OTHER_DEVICE_KEY, status);
    device["name"] = "Windows PC".into();
    device["platform"] = "windows".into();
    device["created_at"] = "2026-01-02T03:04:05.123456Z".into();
    if let Some(revoked_at) = revoked_at {
        device["revoked_at"] = revoked_at.into();
    }
    device
}

#[test]
fn the_accounts_devices_are_listed_with_this_device_marked() {
    // A store that holds no device of its own: the list is the account's,
    // and nothing is marked.
    let mut host = Host::new();
    assert_eq!(host.listed_devices(), AccountDevices::Listed(Vec::new()));
    host.service.devices.push(other_device("active", None));
    let AccountDevices::Listed(devices) = host.listed_devices() else {
        panic!()
    };
    assert_eq!(devices.len(), 1);
    assert!(!devices[0].this_device);

    // Registered: this device is marked by its identity, a revoked one is
    // listed with its time, in the service's order.
    let (mut host, _) = Host::with_keys();
    let ticket = host.register();
    assert_eq!(
        host.registers(ticket),
        (first_registration(), DeviceRegistration::Registered)
    );
    host.service.devices.insert(
        0,
        other_device("revoked", Some("2026-02-03T04:05:06.987654321+01:00")),
    );
    let expected = vec![
        AccountDevice {
            id: "b3RoZXItZGV2aWNlLWlk".into(),
            name: "Windows PC".into(),
            platform: "windows".into(),
            status: AccountDeviceStatus::Revoked,
            created_ms: 1_767_323_045_123,
            revoked_ms: Some(1_770_087_906_987),
            this_device: false,
        },
        AccountDevice {
            id: device_id(),
            name: NAME.into(),
            platform: PLATFORM.into(),
            status: AccountDeviceStatus::Active,
            created_ms: 1_767_323_045_000,
            revoked_ms: None,
            this_device: true,
        },
    ];
    assert_eq!(host.listed_devices(), AccountDevices::Listed(expected));
    // A status that the core does not know is told as such.
    host.service.devices[0]["status"] = "pending".into();
    let AccountDevices::Listed(devices) = host.listed_devices() else {
        panic!()
    };
    assert_eq!(devices[0].status, AccountDeviceStatus::Other);
    // The service lists this device as revoked: it stays marked.
    host.service.devices[1]["status"] = "revoked".into();
    let AccountDevices::Listed(devices) = host.listed_devices() else {
        panic!()
    };
    assert!(devices[1].this_device && devices[1].status == AccountDeviceStatus::Revoked);
    // The same identity twice: one device is marked at most.
    let twice = host.service.devices[1].clone();
    host.service.devices.push(twice);
    let AccountDevices::Listed(devices) = host.listed_devices() else {
        panic!()
    };
    let marked: Vec<bool> = devices.iter().map(|device| device.this_device).collect();
    assert_eq!(marked, [false, true, false]);
    host.quiet();
}

#[test]
fn a_list_that_cannot_be_read_or_is_refused_says_why_and_changes_nothing() {
    let (mut host, _) = Host::with_keys();
    let ticket = host.register();
    assert_eq!(host.registers(ticket).1, DeviceRegistration::Registered);
    let unreadable = serde_json::to_vec(&serde_json::json!([{
        "device_key_id": device_id(),
        "name": NAME,
        "platform": PLATFORM,
        "status": "active",
        "created_at": "yesterday",
    }]))
    .unwrap();
    for (answer, expected) in [
        (response(401, b"{}"), AccountDevices::NotSignedIn),
        (response(403, b"{}"), AccountDevices::Unavailable),
        (response(500, b"{}"), AccountDevices::Unavailable),
        (HttpAnswer::NoResponse, AccountDevices::Unavailable),
        (
            response(200, b"{\"devices\":[]}"),
            AccountDevices::Unavailable,
        ),
        (response(200, &unreadable), AccountDevices::Unavailable),
    ] {
        let revisions = host.revisions.len();
        let ticket = host.list_devices();
        host.answers(DEVICES, answer);
        assert_eq!(host.devices(ticket), expected);
        assert_eq!(host.revisions.len(), revisions);
    }
    // Another store's list is refused before anything is asked.
    let ticket = host
        .runtime
        .submit(
            host.handle,
            Work::ListDevices {
                store: StoreId::from_bytes([9; 16]),
            },
        )
        .unwrap();
    assert!(matches!(
        host.event(),
        Event::Completed {
            ticket: answered,
            completion: Completion::Failed(phi_store::data::Error::StaleSession),
        } if answered == ticket
    ));
    host.quiet();
}

#[test]
fn a_list_waits_for_no_other_step_and_a_close_ends_it() {
    let (mut host, _) = Host::with_keys();
    // While the registration waits for the device key, the list does
    // nothing.
    let waiting = host.register_as(NAME, PLATFORM);
    let key = host.key_effect(false);
    let ticket = host.list_devices();
    assert_eq!(host.devices(ticket), AccountDevices::Busy);
    host.give_key(key, DEVICE_KEY);
    assert_eq!(
        host.registers(waiting),
        (first_registration(), DeviceRegistration::Registered)
    );
    // A list that waits for its answer blocks another step, and a close
    // ends it as cancelled.
    let ticket = host.list_devices();
    let (_token, request) = host.request();
    assert_eq!(Host::named(&request), DEVICES);
    let blocked = host.register_as(NAME, PLATFORM);
    assert_eq!(host.registration(blocked), DeviceRegistration::Busy);
    let undelivered = host.remount();
    assert!(
        undelivered.iter().any(|event| matches!(
            event,
            Event::Completed {
                ticket: answered,
                completion: Completion::Cancelled,
            } if *answered == ticket
        )),
        "{undelivered:?}"
    );
    // The next mount lists again.
    assert!(
        matches!(host.listed_devices(), AccountDevices::Listed(devices) if devices.len() == 1 && devices[0].this_device)
    );
}
