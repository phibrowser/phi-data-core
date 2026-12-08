//! The account key state on the real runtime path with the synthetic key
//! service: an instance with the key state (sync-service `b93d1a2`) and an
//! instance from before it, which answers a create with 204, ignores a name
//! and reports none. A device on the core
//! names the key state of the account key that each flow obtained, from the
//! answer that the key came with, and names nothing where it learned none; a
//! stale name is refused by the service and the user is led where the account
//! is now.
use super::*;

/// The test clock of a probed host and its count of namings.
struct Probes {
    clock: std::sync::Arc<std::sync::atomic::AtomicU64>,
    named: std::sync::Arc<std::sync::atomic::AtomicU32>,
}
impl Probes {
    fn later(&self, ms: u64) {
        self.clock
            .fetch_add(ms, std::sync::atomic::Ordering::SeqCst);
    }
    fn named(&self) -> u32 {
        self.named.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Host {
    /// An account that this device created, registered with and paired, on
    /// an instance with (`routes`) or without the key state.
    fn paired_on(routes: bool) -> (Self, String) {
        Self::paired_from(Host::with_profiles(&[("Default", "Person 1")]), routes)
    }

    /// As `paired_on`, on a host with a test clock that counts the namings
    /// of this device's key state.
    fn probed_on(routes: bool) -> (Self, String, Probes) {
        let probes = Probes {
            clock: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1_000_000)),
            named: std::sync::Arc::default(),
        };
        let account = Account::new();
        let runtime = Runtime::new();
        let mut config = account.fresh();
        config.probe.clock = Some(probes.clock.clone());
        config.probe.key_state_named = Some(probes.named.clone());
        let handle = runtime.open(config).unwrap();
        let store = ready(&runtime, handle);
        let natives = vec![NativeProfileName {
            id: LocalProfileId::new("Default".into()).unwrap(),
            name: "Person 1".into(),
            device_only: false,
        }];
        let Command::InitializeAccount(mut rows) = first_rows() else {
            panic!()
        };
        rows.owner = natives[0].id.clone();
        rows.profiles = natives.clone();
        assert!(matches!(
            run(&runtime, handle, store, 1, Command::InitializeAccount(rows)),
            Outcome::Changed(_)
        ));
        let host = Self::mounted(account, runtime, handle, store, natives);
        let (host, code) = Self::paired_from(host, routes);
        (host, code, probes)
    }

    fn paired_from(mut host: Self, routes: bool) -> (Self, String) {
        host.service.key_states = routes;
        let code = host.code();
        let ticket = host.confirm_with_key(&code);
        assert_eq!(host.serve(), "PUT /keys/v1/account");
        if !routes {
            // The create answered 204: the account is read back.
            assert_eq!(host.serve(), "GET /keys/v1/account");
        }
        assert_eq!(host.recovery(ticket), Recovery::Confirmed);
        assert_eq!(host.registers_device().1, DeviceRegistration::Registered);
        host.reviews_nothing();
        let ticket = host.confirm_pairing();
        let (_, completion) = host.runs(ticket);
        assert!(
            matches!(completion, Completion::Pairing(Pairing::Paired)),
            "{completion:?}"
        );
        (host, code)
    }

    /// The key state that the service holds for the device `key`'s envelope.
    fn bound(&self, key: [u8; 32]) -> serde_json::Value {
        self.service
            .devices
            .iter()
            .find(|device| device["device_key_id"] == id_of(key).as_str())
            .unwrap()["bound"]
            .clone()
    }
}

/// Every flow names the key state that it learned with its account key: the
/// first device's registration (from the create), the approval of a legacy
/// device's join (from this device's envelope at the unlock), a join by
/// recovery code (from the account's answer) and a join by approval of
/// another device on the core (from the grant). Without the routes, as on
/// an instance before the key state, no request names anything, every flow
/// ends as before and the writes are the same; the one request added there
/// is the read of the account after the create, as the Mac client adds it.
#[test]
fn every_flow_names_the_key_state_it_learned_and_none_without_the_routes() {
    let mut runs = Vec::new();
    for routes in [false, true] {
        let (mut first, code) = Host::paired_on(routes);
        let state = first.service.key_state.clone();
        assert_eq!(state.is_some(), routes);
        let named =
            |state: &Option<String>| state.clone().map_or(serde_json::Value::Null, Into::into);
        if routes {
            assert_eq!(first.bound(DEVICE_KEY), named(&state));
        }
        // The first device approves a legacy device's join with its own key
        // state, read with its envelope at the unlock.
        first.unlocks();
        first.service.joins.now_ms = crate::wall_ms();
        let legacy = first.legacy_asks([77; 32]);
        let legacy_code = DevicePrivateKey::from_bytes(&[77; 32])
            .unwrap()
            .public_key()
            .unwrap()
            .verification_code();
        let (_, decision) = first.decides(&legacy, Some(&legacy_code));
        assert_eq!(decision, JoinRequestDecision::Approved);
        assert_eq!(first.row(&legacy).granted_key_state, state, "{routes}");
        // A second device joins with the recovery code.
        let mut second = Host::second(&mut first);
        assert_eq!(second.joins(&code).1, Join::Joined);
        assert_eq!(second.registers_device().1, DeviceRegistration::Registered);
        if routes {
            assert_eq!(second.bound(OTHER_DEVICE_KEY), named(&state));
        }
        // A third device on the core asks, the first approves, the third
        // registers with the granted key state.
        let mut third = Host::new();
        third.key = [91; 32];
        second.hands_over(&mut third);
        let JoinApproval::Waiting {
            code: asked_code, ..
        } = third.asks_approval().1
        else {
            panic!()
        };
        third.hands_over(&mut first);
        let JoinRequests::Listed { requests: list, .. } = first.lists_requests() else {
            panic!()
        };
        let request = list
            .iter()
            .find(|item| item.verification_code == asked_code)
            .unwrap()
            .request_id
            .clone();
        assert_eq!(
            first.decides(&request, Some(&asked_code)).1,
            JoinRequestDecision::Approved
        );
        first.hands_over(&mut third);
        assert_eq!(third.checks_approval().1, JoinApproval::Approved);
        assert_eq!(third.registers_device().1, DeviceRegistration::Registered);
        if routes {
            assert_eq!(third.bound([91; 32]), named(&state));
        } else {
            // Without the routes no request named a key state.
            assert!(
                third
                    .service
                    .seen
                    .iter()
                    .all(|body| !body.contains("key_state_id")),
                "{:?}",
                third.service.seen
            );
        }
        // Random identities (of Profiles and operations) differ by run, and
        // the `phi` key is created on the conditional route with the key
        // state.
        let shape = |request: &String| {
            request
                .split('/')
                .map(|part| {
                    let uuid = part.len() == 36
                        && part.char_indices().all(|(at, c)| {
                            if [8, 13, 18, 23].contains(&at) {
                                c == '-'
                            } else {
                                c.is_ascii_hexdigit()
                            }
                        });
                    if uuid { "{id}" } else { part }
                })
                .collect::<Vec<_>>()
                .join("/")
                .replace(
                    "/keys/v1/key-states/{id}/domains/phi",
                    "/keys/v1/domains/phi",
                )
        };
        runs.push(third.service.requests.iter().map(shape).collect::<Vec<_>>());
    }
    // The same requests in both, but for the read after the create.
    let (mut without, with) = (runs.remove(0), runs.remove(0));
    let create = without
        .iter()
        .position(|request| request == "PUT /keys/v1/account")
        .unwrap();
    assert_eq!(without.remove(create + 1), "GET /keys/v1/account");
    assert_eq!(without, with);
}

/// A key state that is no longer the account's (it was reset and set up
/// again meanwhile) is refused by the service and nothing is written: a
/// registration ends with the join (the user joins the account as it is
/// now), and an approval leaves the request waiting and says that this
/// device cannot approve.
#[test]
fn a_stale_key_state_is_refused_and_the_user_is_led_where_the_account_is() {
    // The registration of the first device, after its create.
    let mut host = Host::with_profiles(&[("Default", "Person 1")]);
    host.service.key_states = true;
    let code = host.code();
    let ticket = host.confirm_with_key(&code);
    assert_eq!(host.serve(), "PUT /keys/v1/account");
    assert_eq!(host.recovery(ticket), Recovery::Confirmed);
    host.service.replace_key_state();
    let (_, outcome) = host.registers_device();
    assert_eq!(outcome, DeviceRegistration::JoinRequired);
    assert!(host.service.devices.is_empty());
    // The join that it leads to is admitted and registers with the
    // account's key state as it is now.
    assert_eq!(host.joins(&code).1, Join::Joined);
    assert_eq!(host.registers_device().1, DeviceRegistration::Registered);
    let now = host.service.key_state.clone().unwrap();
    assert_eq!(host.bound(DEVICE_KEY), serde_json::Value::from(now));
    // A join with the recovery code whose account was reset before the
    // registration.
    let (mut first, code) = Host::paired_on(true);
    let mut second = Host::second(&mut first);
    assert_eq!(second.joins(&code).1, Join::Joined);
    second.service.replace_key_state();
    assert_eq!(
        second.registers_device().1,
        DeviceRegistration::JoinRequired
    );
    assert_eq!(second.service.devices.len(), 1);
    assert_eq!(second.joins(&code).1, Join::Joined);
    assert_eq!(second.registers_device().1, DeviceRegistration::Registered);
    let now = second.service.key_state.clone().unwrap();
    assert_eq!(second.bound(OTHER_DEVICE_KEY), serde_json::Value::from(now));
    // An approver whose account key is from before the reset.
    second.hands_over(&mut first);
    first.unlocks();
    first.service.replace_key_state();
    first.service.joins.now_ms = crate::wall_ms();
    let request = first.legacy_asks([77; 32]);
    let code = DevicePrivateKey::from_bytes(&[77; 32])
        .unwrap()
        .public_key()
        .unwrap()
        .verification_code();
    let (asked, decision) = first.decides(&request, Some(&code));
    assert_eq!(decision, JoinRequestDecision::NotEnrolled, "{asked:?}");
    assert_eq!(first.row(&request).status, "pending");
}

/// A create whose answer was lost is settled by reading what the service
/// holds; when it holds this bootstrap's recovery envelope, its key state is
/// the bootstrap's account key's, and the registration names it. Another
/// device's keys name nothing for this device.
#[test]
fn a_create_settled_by_a_read_learns_its_key_state_from_the_read() {
    let mut host = Host::new();
    host.service.key_states = true;
    let code = host.code();
    let ticket = host.confirm_with_key(&code);
    let (create, body) = host.create_effect();
    host.service.create(&body);
    host.answer(create, HttpAnswer::NoResponse);
    let read = host.read_effect();
    host.answer(read, host.service.read());
    assert_eq!(host.recovery(ticket), Recovery::Confirmed);
    assert_eq!(host.registers_device().1, DeviceRegistration::Registered);
    let state = host.service.key_state.clone().unwrap();
    assert_eq!(host.bound(DEVICE_KEY), serde_json::Value::from(state));
}

/// A create that reports no key state (an instance before the key state
/// answers 204) is read back, as the Mac client reads it
/// (`AccountKeyManager.keyStateIdOfAccount` at Mac `3d5863f2`). The account
/// that holds this setup's recovery envelope is this setup's, and its key
/// state names the registration. Another setup's envelope, or no account,
/// means that the account was reset after this create: the setup ends with
/// an error that offers another try, nothing is registered, and the next try
/// asks the account as it is then (the join, or the same keys created once
/// more). A read that fails proves nothing: the setup goes on unnamed.
#[test]
fn a_create_without_a_key_state_is_read_back_as_the_mac_client_does() {
    let creates = |quiet: bool| {
        let mut host = Host::with_profiles(&[("Default", "Person 1")]);
        host.service.key_states = true;
        host.service.quiet_create = quiet;
        let code = host.code();
        let ticket = host.confirm_with_key(&code);
        assert_eq!(host.serve(), "PUT /keys/v1/account");
        (host, code, ticket)
    };
    let read = |host: &mut Host| {
        let (token, request) = host.request();
        assert_eq!(Host::named(&request), "GET /keys/v1/account");
        token
    };

    // The same envelope: the read's key state names the registration.
    let (mut host, _, ticket) = creates(true);
    assert_eq!(host.serve(), "GET /keys/v1/account");
    assert_eq!(host.recovery(ticket), Recovery::Confirmed);
    assert_eq!(host.registers_device().1, DeviceRegistration::Registered);
    let state = host.service.key_state.clone().unwrap();
    assert_eq!(host.bound(DEVICE_KEY), serde_json::Value::from(state));

    // A create that reported its key state is not read back.
    let (mut host, _, ticket) = creates(false);
    assert_eq!(host.recovery(ticket), Recovery::Confirmed);
    assert_eq!(
        host.service.requests,
        ["PUT /keys/v1/account"].map(String::from)
    );

    // Another setup's envelope: the account was reset and set up again.
    let (mut host, code, ticket) = creates(true);
    let token = read(&mut host);
    host.service.replace_key_state();
    let account = host.service.account.as_mut().unwrap();
    account["recovery_ark_envelope"] = "b3RoZXIgc2V0dXA=".into();
    let answer = host.service.read();
    host.answer(token, answer);
    assert_eq!(host.recovery(ticket), Recovery::Unavailable);
    assert!(host.service.devices.is_empty());
    // The next try asks the account as it is and leads to the join.
    let ticket = host.confirm_with_key(&code);
    assert_eq!(host.serve(), "GET /keys/v1/account");
    assert_eq!(host.recovery(ticket), Recovery::JoinRequired);
    assert!(host.service.devices.is_empty());

    // No account: it was reset after the create.
    let (mut host, code, ticket) = creates(true);
    let token = read(&mut host);
    host.service.account = None;
    host.answer(token, response(404, br#"{"code":"not_found"}"#));
    assert_eq!(host.recovery(ticket), Recovery::Unavailable);
    assert!(host.service.devices.is_empty());
    // The next try creates the same keys once more, under the same code,
    // and goes on with the key state that the read reports.
    let ticket = host.confirm_with_key(&code);
    assert_eq!(host.serve(), "GET /keys/v1/account");
    assert_eq!(host.serve(), "PUT /keys/v1/account");
    assert_eq!(host.serve(), "GET /keys/v1/account");
    assert_eq!(host.recovery(ticket), Recovery::Confirmed);
    assert_eq!(host.registers_device().1, DeviceRegistration::Registered);
    let state = host.service.key_state.clone().unwrap();
    assert_eq!(host.bound(DEVICE_KEY), serde_json::Value::from(state));

    // A read that fails: the setup goes on, and nothing is named.
    let (mut host, _, ticket) = creates(true);
    let token = read(&mut host);
    host.answer(token, response(503, b""));
    assert_eq!(host.recovery(ticket), Recovery::Confirmed);
    assert_eq!(host.registers_device().1, DeviceRegistration::Registered);
    assert_eq!(host.bound(DEVICE_KEY), serde_json::Value::Null);
    assert!(
        host.service
            .seen
            .iter()
            .all(|body| !body.contains("key_state_id"))
    );
}

/// The requests to the key service that a host made, by method and path.
fn asked(host: &Host, prefix: &str) -> usize {
    host.service
        .requests
        .iter()
        .filter(|request| request.starts_with(prefix))
        .count()
}

/// With the key state that the setup learned, the account's `phi` key is
/// created only on the conditional route bound to it (the Mac client at
/// `3d5863f2`, `PhiDomainKeyManager.create`); without one, unconditionally
/// as before. A 404 (an instance without that route) and
/// `key_state_changed` write nothing and fall back to nothing: the
/// registration says that the service is not available, and the next try
/// creates the key bound.
#[test]
fn the_phi_key_is_created_only_bound_to_the_key_state_that_the_setup_learned() {
    let (host, _) = Host::paired_on(true);
    let state = host.service.key_state.clone().unwrap();
    assert_eq!(host.service.domain_bound.as_deref(), Some(state.as_str()));
    assert_eq!(
        asked(
            &host,
            &format!("PUT /keys/v1/key-states/{state}/domains/phi")
        ),
        1
    );
    assert_eq!(asked(&host, "PUT /keys/v1/domains/phi"), 0);
    // Without the routes: the unconditional create, as before.
    let (host, _) = Host::paired_on(false);
    assert_eq!(asked(&host, "PUT /keys/v1/domains/phi"), 1);
    assert_eq!(asked(&host, "PUT /keys/v1/key-states/"), 0);
    assert!(host.service.domain_bound.is_none());

    for (status, body) in [
        (404, &br#"{"message":"Not Found"}"#[..]),
        (409, &br#"{"code":"key_state_changed","message":"no"}"#[..]),
    ] {
        let mut host = Host::with_profiles(&[("Default", "Person 1")]);
        host.service.key_states = true;
        let code = host.code();
        let ticket = host.confirm_with_key(&code);
        host.serves_create();
        assert_eq!(host.recovery(ticket), Recovery::Confirmed);
        host.service
            .scripted
            .push_back(("PUT /keys/v1/key-states/", status, body));
        assert_eq!(
            host.registers_device().1,
            DeviceRegistration::Unavailable,
            "{status}"
        );
        assert!(host.service.domain.is_none());
        assert_eq!(asked(&host, "PUT /keys/v1/domains/phi"), 0);
        // The next try creates it bound.
        assert_eq!(host.registers_device().1, DeviceRegistration::Registered);
        assert_eq!(host.service.domain_bound, host.service.key_state);
        assert_eq!(asked(&host, "PUT /keys/v1/domains/phi"), 0);
    }
}

/// A device of an account set up before the key state is named from the
/// evidence of the `phi` key that its account key opens, and vouches for
/// the key (the Mac client at `3d5863f2`, `PhiDomainKeyManager`
/// `useKeyStateEvidence` and `AccountKeyManager.nameKeyState`); its new
/// envelope holds the same account key. A named device vouches for an
/// unbound key, and a bound key names an unnamed device without a vouch.
/// Each naming is told once (the notice for the shared device item).
#[test]
fn a_device_from_before_the_key_state_is_named_from_the_phi_key_and_vouches() {
    // The account's key state read with the unbound key names the device,
    // which then vouches.
    let (mut host, _, probes) = Host::probed_on(false);
    host.service.adopt_key_states();
    let state = host.service.key_state.clone().unwrap();
    let before = base64::engine::general_purpose::STANDARD
        .decode(host.service.devices[0]["ark_envelope"].as_str().unwrap())
        .unwrap();
    host.unlocks();
    assert_eq!(
        host.bound(DEVICE_KEY),
        serde_json::Value::from(state.clone())
    );
    assert_eq!(host.service.domain_bound.as_deref(), Some(state.as_str()));
    assert_eq!(probes.named(), 1);
    assert_eq!(asked(&host, "PUT /keys/v1/devices/"), 1);
    assert_eq!(asked(&host, "PUT /keys/v1/key-states/"), 1);
    // The new envelope holds the same account key for this device.
    let envelope = |host: &Host| {
        base64::engine::general_purpose::STANDARD
            .decode(host.service.devices[0]["ark_envelope"].as_str().unwrap())
            .unwrap()
    };
    let private = DevicePrivateKey::from_bytes(&DEVICE_KEY).unwrap();
    phi_core::keys::registration::open_matching_device_key(
        &envelope(&host),
        &before,
        &private.public_key().unwrap(),
        &private,
    )
    .unwrap();
    assert_ne!(envelope(&host), before);
    // Nothing more is owed: later rounds send nothing of it.
    host.service.requests.clear();
    probes.later(16 * 60_000);
    host.syncs();
    assert_eq!(asked(&host, "PUT /keys/v1/devices/"), 0);
    assert_eq!(asked(&host, "PUT /keys/v1/key-states/"), 0);
    assert_eq!(probes.named(), 1);

    // A device named K vouches for an unbound key (one created unnamed
    // before this device registered named).
    let (mut host, _, probes) = Host::probed_on(false);
    host.service.adopt_key_states();
    let state = host.service.key_state.clone().unwrap();
    host.service.devices[0]["bound"] = state.clone().into();
    host.unlocks();
    assert_eq!(host.service.domain_bound.as_deref(), Some(state.as_str()));
    assert_eq!(asked(&host, "PUT /keys/v1/devices/"), 0);
    assert_eq!(asked(&host, "PUT /keys/v1/key-states/"), 1);
    assert_eq!(probes.named(), 0);

    // A key bound to K (another device vouched) names an unnamed device,
    // without a vouch.
    let (mut host, _, probes) = Host::probed_on(false);
    host.service.adopt_key_states();
    let state = host.service.key_state.clone().unwrap();
    host.service.domain_bound = Some(state.clone());
    host.unlocks();
    assert_eq!(host.bound(DEVICE_KEY), serde_json::Value::from(state));
    assert_eq!(asked(&host, "PUT /keys/v1/devices/"), 1);
    assert_eq!(asked(&host, "PUT /keys/v1/key-states/"), 0);
    assert_eq!(probes.named(), 1);
}

/// Nothing is named from an unbound key while the account's key state is
/// not reported: after a recorded reset, and on an instance without the key
/// state.
#[test]
fn nothing_is_named_without_the_evidence() {
    for marked in [true, false] {
        let (mut host, _, probes) = Host::probed_on(false);
        if marked {
            host.service.adopt_key_states();
            host.service.reset_marked = true;
        }
        host.unlocks();
        assert_eq!(asked(&host, "PUT /keys/v1/devices/"), 0, "{marked}");
        assert_eq!(asked(&host, "PUT /keys/v1/key-states/"), 0, "{marked}");
        assert_eq!(host.bound(DEVICE_KEY), serde_json::Value::Null);
        assert_eq!(probes.named(), 0);
    }
}

/// A naming that failed for a reason that may pass is tried again when the
/// startup is ready and the wait is over: 30 seconds after the first
/// failure, 60 after the second. A `key_state_changed` (the account key is
/// from before a reset) drops the work: nothing is named or vouched, ever.
#[test]
fn a_lost_naming_is_retried_with_a_backoff_and_a_refused_one_is_dropped() {
    let (mut host, _, probes) = Host::probed_on(false);
    host.service.adopt_key_states();
    let state = host.service.key_state.clone().unwrap();
    for _ in 0..2 {
        host.service
            .scripted
            .push_back(("PUT /keys/v1/devices/", 503, b""));
    }
    host.unlocks();
    assert_eq!(asked(&host, "PUT /keys/v1/devices/"), 1);
    let tries = |host: &mut Host| {
        host.syncs();
        asked(host, "PUT /keys/v1/devices/")
    };
    assert_eq!(tries(&mut host), 1);
    probes.later(29_999);
    assert_eq!(tries(&mut host), 1);
    probes.later(1);
    assert_eq!(tries(&mut host), 2);
    probes.later(59_999);
    assert_eq!(tries(&mut host), 2);
    assert_eq!(probes.named(), 0);
    probes.later(1);
    assert_eq!(tries(&mut host), 3);
    assert_eq!(
        host.bound(DEVICE_KEY),
        serde_json::Value::from(state.clone())
    );
    assert_eq!(host.service.domain_bound.as_deref(), Some(state.as_str()));
    assert_eq!(probes.named(), 1);

    let (mut host, _, probes) = Host::probed_on(false);
    host.service.adopt_key_states();
    host.service.scripted.push_back((
        "PUT /keys/v1/devices/",
        409,
        br#"{"code":"key_state_changed","message":"no"}"#,
    ));
    host.unlocks();
    probes.later(16 * 60_000);
    host.syncs();
    assert_eq!(asked(&host, "PUT /keys/v1/devices/"), 1);
    assert_eq!(asked(&host, "PUT /keys/v1/key-states/"), 0);
    assert_eq!(host.bound(DEVICE_KEY), serde_json::Value::Null);
    assert_eq!(probes.named(), 0);
}

/// The synthetic key service follows the key state rules that the service's
/// SQL showed (`compatibility/key-state-service.json`, recorded from
/// sync-service `b93d1a2` in a disposable PostgreSQL cluster): each recorded
/// step is played on the model through its routes, and what the model then
/// answers is compared with the recorded observation.
#[test]
fn the_synthetic_key_service_follows_the_recorded_key_state_rules() {
    use serde_json::{Value, json};
    let reference: Value = serde_json::from_str(include_str!(
        "../../../compatibility/key-state-service.json"
    ))
    .unwrap();
    let standard = base64::engine::general_purpose::STANDARD;
    let status = |answer: &HttpAnswer| match answer {
        HttpAnswer::Response { status, .. } => *status,
        other => panic!("{other:?}"),
    };
    let body = |answer: &HttpAnswer| match answer {
        HttpAnswer::Response { body, .. } => serde_json::from_slice::<Value>(body).ok(),
        other => panic!("{other:?}"),
    };
    let named = |member: &Value| {
        if member.as_str().unwrap_or("").is_empty() {
            ""
        } else {
            "named"
        }
    };
    let text = |encoded: &Value| {
        String::from_utf8(standard.decode(encoded.as_str().unwrap()).unwrap()).unwrap()
    };
    let request = |method: Method, path: &str, json: Value| http::Request {
        method,
        path: path.into(),
        body: Some(Body::Json(json.to_string().into_bytes())),
    };
    let get = |path: &str| http::Request {
        method: Method::Get,
        path: path.into(),
        body: None,
    };
    // A service whose account has its first key state, or none.
    let account = |key_state: bool| {
        let mut service = Service {
            key_states: true,
            ..Service::default()
        };
        if key_state {
            service.adopt_key_states();
        }
        service
    };
    let register = |service: &mut Service, device: &str, envelope: Option<&str>, name: bool| {
        let mut json = json!({"device_key_id": device, "public_key": "cGs=", "name": "Mac", "platform": "macos"});
        if let Some(envelope) = envelope {
            json["ark_envelope"] = standard.encode(envelope).into();
            if name {
                json["key_state_id"] = service.key_state.clone().into();
            }
        }
        service.answer(&request(Method::Post, "/keys/v1/devices", json))
    };
    let set = |service: &mut Service, device: &str, envelope: &str, name: Option<String>| {
        let mut json = json!({"ark_envelope": standard.encode(envelope)});
        if let Some(name) = name {
            json["key_state_id"] = name.into();
        }
        service.answer(&request(
            Method::Put,
            &format!("/keys/v1/devices/{device}/envelope"),
            json,
        ))
    };
    let envelope = |service: &mut Service, device: &str| {
        let answer = service.answer(&get(&format!("/keys/v1/devices/{device}/envelope")));
        body(&answer).map(|read| {
            json!({"envelope": text(&read["ark_envelope"]), "key_state_id": named(&read["key_state_id"])})
        })
    };
    let domain = |service: &mut Service| {
        let answer = service.answer(&get("/keys/v1/domains/phi"));
        (status(&answer) == 200).then(|| {
            let read = body(&answer).unwrap();
            json!({
                "envelope": text(&read["domain_key_envelope"]),
                "key_state_id": named(&read["key_state_id"]),
                "account_key_state_id": named(&read["account_key_state_id"]),
            })
        })
    };
    let create = |service: &mut Service, key: &str, name: Option<String>| {
        let json = json!({"domain_key_envelope": standard.encode(key)});
        let path = match name {
            Some(name) => format!("/keys/v1/key-states/{name}/domains/phi"),
            None => "/keys/v1/domains/phi".into(),
        };
        status(&service.answer(&request(Method::Put, &path, json)))
    };
    let mut seen: Vec<Value> = Vec::new();

    let mut a = account(true);
    let k1 = a.key_state.clone().unwrap();
    let canonical = k1.len() == 36
        && k1.char_indices().all(|(at, c)| {
            if [8, 13, 18, 23].contains(&at) {
                c == '-'
            } else {
                c.is_ascii_digit() || ('a'..='f').contains(&c)
            }
        });
    seen.push(json!({"case": "key_state_is_a_canonical_uuid", "value": canonical}));
    // The check of a named write, here on the device envelope's route.
    register(&mut a, "d0", Some("env-0"), false);
    let check = |service: &mut Service, name: &str| match status(&set(
        service,
        "d0",
        "env-0",
        Some(name.into()),
    )) {
        204 => "current",
        409 => "key_state_changed",
        other => panic!("{other}"),
    };
    seen.push(json!({"case": "check_current", "value": check(&mut a, &k1)}));
    let other = "7d2f1a90-1c3e-4f5a-8b6d-9e0a1b2c3d4e";
    seen.push(json!({"case": "check_other_id", "value": check(&mut a, other)}));
    let mut none = account(false);
    register(&mut none, "d0", Some("env-0"), false);
    seen.push(json!({"case": "check_no_key_state", "value": check(&mut none, &k1)}));
    for (case, device, env, name) in [
        ("register_named", "d1", "env-1", true),
        ("register_unnamed", "d2", "env-2", false),
    ] {
        let inserted = u8::from(status(&register(&mut a, device, Some(env), name)) == 204);
        seen.push(json!({"case": case, "inserted": inserted, "read": envelope(&mut a, device)}));
    }
    register(&mut a, "d1", None, false);
    seen.push(
        json!({"case": "update_without_envelope_keeps_binding", "read": envelope(&mut a, "d1")}),
    );
    register(&mut a, "d1", Some("env-1b"), false);
    seen.push(
        json!({"case": "update_unnamed_envelope_clears_binding", "read": envelope(&mut a, "d1")}),
    );
    register(&mut a, "d1", Some("env-1c"), true);
    seen.push(json!({"case": "update_named_envelope_binds", "read": envelope(&mut a, "d1")}));
    for (case, env, name) in [
        ("set_envelope_named", "env-2b", Some(k1.clone())),
        ("set_envelope_unnamed", "env-2c", None),
    ] {
        let updated = u8::from(status(&set(&mut a, "d2", env, name)) == 204);
        seen.push(json!({"case": case, "updated": updated, "read": envelope(&mut a, "d2")}));
    }
    let updated = u8::from(status(&set(&mut a, "missing", "x", None)) == 204);
    seen.push(json!({"case": "set_envelope_unknown_device", "updated": updated}));
    // An older binary writes the envelope without a name.
    set(&mut a, "d2", "env-2d", Some(k1.clone()));
    set(&mut a, "d2", "env-2e", None);
    seen.push(
        json!({"case": "envelope_replaced_by_an_older_binary", "read": envelope(&mut a, "d2")}),
    );
    // The unnamed create needs a key state: the model refuses it with 404.
    let mut probe = account(true);
    let allowed = create(&mut probe, "k", None) != 404;
    let refused = create(&mut account(false), "k", None) == 404;
    seen.push(json!({"case": "unnamed_create_needs_a_key_state", "a": allowed, "none": !refused}));
    seen.push(json!({"case": "domain_absent", "read": domain(&mut a)}));
    let inserted = u8::from(create(&mut a, "key-a", Some(k1.clone())) == 201);
    seen.push(json!({"case": "conditional_create", "inserted": inserted, "read": domain(&mut a)}));
    // A replay of the same bytes vouches (200); other bytes are a conflict.
    for (case, key) in [
        ("conditional_replay_same_bytes", "key-a"),
        ("conditional_other_bytes", "key-other"),
    ] {
        let answered = create(&mut a, key, Some(k1.clone()));
        let (inserted, vouched) = (u8::from(answered == 201), u8::from(answered == 200));
        seen.push(
            json!({"case": case, "inserted": inserted, "vouched": vouched, "read": domain(&mut a)}),
        );
    }
    let mut b = account(true);
    let k2 = b.key_state.clone().unwrap();
    let inserted = u8::from(create(&mut b, "key-b", None) == 201);
    seen.push(json!({"case": "unnamed_create", "inserted": inserted, "read": domain(&mut b)}));
    let answered = create(&mut b, "key-b", Some(k2));
    let (inserted, vouched) = (u8::from(answered == 201), u8::from(answered == 200));
    seen.push(json!({"case": "vouch_binds_an_unnamed_key", "inserted": inserted, "vouched": vouched, "read": domain(&mut b)}));
    let mut c = account(true);
    create(&mut c, "key-c", None);
    c.reset_marked = true;
    seen.push(
        json!({"case": "recorded_reset_hides_the_account_key_state", "read": domain(&mut c)}),
    );
    // A key that an account without a key state holds.
    let mut nokeys = account(false);
    nokeys.domain = Some(standard.encode("key-n"));
    seen.push(json!({"case": "key_without_key_state", "read": domain(&mut nokeys)}));

    assert_eq!(Value::from(seen), reference["cases"]);
}
