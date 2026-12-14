//! Joining an account by the approval of another device, the asking side
//! (ABI 1.59), on the real runtime path: a second device with a store, a
//! device key and a host of its own, the synthetic key service of the first
//! (with the join routes of sync-service `8c5b3d8`), and an approving device
//! that acts as the legacy Mac client acts (`DeviceApprovalService`: the
//! pending list, the account key sealed for the request's key, the legacy
//! approve and deny).
use super::*;

#[path = "setup_approving_tests.rs"]
mod approving;
#[path = "setup_approval_remount_tests.rs"]
mod remount;
use crate::{JoinApproval, JoinCancellation};
use phi_core::keys::{SymmetricKey, seal_device};

const PENDING: &str = "GET /keys/v1/join-requests?status=pending";

impl Host {
    fn ask(&mut self, work: Work) -> (Vec<String>, Completion) {
        let ticket = self.runtime.submit(self.handle, work).unwrap();
        self.runs(ticket)
    }

    fn asks_approval(&mut self) -> (Vec<String>, JoinApproval) {
        let work = Work::JoinByApproval {
            store: self.store,
            name: NAME.into(),
            platform: "macos".into(),
        };
        match self.ask(work) {
            (asked, Completion::JoinApproval(answer)) => (asked, answer),
            (_, other) => panic!("{other:?}"),
        }
    }

    fn checks_approval(&mut self) -> (Vec<String>, JoinApproval) {
        let work = Work::CheckJoinApproval { store: self.store };
        match self.ask(work) {
            (asked, Completion::JoinApproval(answer)) => (asked, answer),
            (_, other) => panic!("{other:?}"),
        }
    }

    fn withdraws_join(&mut self) -> (Vec<String>, JoinCancellation) {
        let work = Work::CancelJoin { store: self.store };
        match self.ask(work) {
            (asked, Completion::JoinCancellation(answer)) => (asked, answer),
            (_, other) => panic!("{other:?}"),
        }
    }

    /// The approving device, as the legacy Mac client approves: the request
    /// as the pending list shows it, the account key sealed for its key, and
    /// the legacy approve with the first device's ID. Returns the service's
    /// status.
    fn legacy_approves(&mut self, ark: &SymmetricKey) -> u16 {
        self.legacy_approves_as(ark, &id_of(DEVICE_KEY))
    }

    /// `legacy_approves` by the device `approver`.
    fn legacy_approves_as(&mut self, ark: &SymmetricKey, approver: &str) -> u16 {
        let (status, body) = served(&self.service.joins.pending());
        assert_eq!(status, 200);
        let list: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let item = &list.as_array().unwrap()[0];
        let key = standard(item["requesting_public_key"].as_str().unwrap());
        let recipient = phi_core::keys::DevicePublicKey::from_bytes(&key).unwrap();
        let envelope = seal_device(ark.expose(), &recipient).unwrap();
        let body = serde_json::json!({
            "granted_ark_envelope": base64::engine::general_purpose::STANDARD.encode(envelope),
            "resolved_by_device_key_id": approver,
        });
        let id = item["request_id"].as_str().unwrap().to_owned();
        self.legacy_resolves(&id, Some(body.to_string()))
    }

    /// The legacy approve (`Some` body) or deny (`None`) of request `id`.
    fn legacy_resolves(&mut self, id: &str, body: Option<String>) -> u16 {
        let path = match &body {
            Some(_) => format!("/keys/v1/join-requests/{id}/approve"),
            None => format!("/keys/v1/join-requests/{id}/deny"),
        };
        let request = http::Request {
            method: Method::Post,
            path,
            body: body.map(|body| Body::Json(body.into_bytes())),
        };
        served(&self.service.answer(&request)).0
    }
}

fn served(answer: &HttpAnswer) -> (u16, Vec<u8>) {
    match answer {
        HttpAnswer::Response { status, body, .. } => (*status, body.clone()),
        other => panic!("{other:?}"),
    }
}

fn standard(text: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .unwrap()
}

fn code_of(key: [u8; 32]) -> String {
    DevicePrivateKey::from_bytes(&key)
        .unwrap()
        .public_key()
        .unwrap()
        .verification_code()
}

fn operation_path(asked: &[String]) -> String {
    asked
        .iter()
        .find(|name| name.starts_with("PUT /keys/v1/join-operations/"))
        .cloned()
        .unwrap()
}

#[test]
fn a_device_on_the_core_asks_and_a_legacy_device_approves() {
    let (mut first, code) = Host::paired();
    let ark = account_key(&first, &code);
    let mut second = Host::second(&mut first);
    second.service.joins.now_ms = 1_796_379_072_000;
    let devices = second.service.devices.clone();

    // The request: the device key (created), the account's waiting requests
    // (none of this key), the request under the store's operation, one read.
    let (asked, answer) = second.asks_approval();
    let put = operation_path(&asked);
    assert_eq!(
        asked,
        [
            "device key",
            PENDING,
            put.as_str(),
            "GET /keys/v1/join-requests/join-request-1"
        ]
    );
    assert_eq!(
        answer,
        JoinApproval::Waiting {
            code: code_of(OTHER_DEVICE_KEY),
            expires_ms: Some(1_796_379_072_000 + 15 * 60 * 1000),
        }
    );
    assert_eq!(second.service.devices, devices);
    // One request, bound to the operation, in the table that the legacy
    // routes read: the legacy device lists it.
    let rows = &second.service.joins.rows;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].operation.as_deref(),
        Some(&put["PUT /keys/v1/join-operations/".len()..])
    );
    let state = second.setup_state();
    assert_eq!(state.stage, SetupStage::AwaitingApproval);
    assert_eq!(state.verification_code, Some(code_of(OTHER_DEVICE_KEY)));

    // Nothing approved yet: one read, still waiting.
    let (asked, answer) = second.checks_approval();
    assert_eq!(
        asked,
        ["device key", "GET /keys/v1/join-requests/join-request-1"]
    );
    assert!(matches!(answer, JoinApproval::Waiting { .. }), "{answer:?}");

    // The legacy device approves; the next read opens the grant and stages
    // the registration. Nothing of the account changes.
    assert_eq!(second.legacy_approves(&ark), 204);
    let (asked, answer) = second.checks_approval();
    assert_eq!(
        asked,
        ["device key", "GET /keys/v1/join-requests/join-request-1"]
    );
    assert_eq!(answer, JoinApproval::Approved);
    assert_eq!(second.service.devices, devices);
    assert_eq!(second.setup_state().stage, SetupStage::Joined);
    // The request no longer waits.
    let (asked, answer) = second.checks_approval();
    assert!(asked.is_empty());
    assert_eq!(answer, JoinApproval::NothingStaged);

    // The registration, as after a join with the recovery code: the
    // envelope holds the first device's account key sealed for this one.
    let (_, outcome) = second.registers_device();
    assert_eq!(outcome, DeviceRegistration::Registered);
    let registered = &second.service.devices[1];
    assert_eq!(registered["device_key_id"], id_of(OTHER_DEVICE_KEY));
    assert_eq!(registered["name"], NAME);
    let sealed = standard(registered["ark_envelope"].as_str().unwrap());
    let opened = open_device_key(
        &sealed,
        &DevicePrivateKey::from_bytes(&OTHER_DEVICE_KEY).unwrap(),
    )
    .unwrap();
    assert_eq!(opened.expose(), ark.expose());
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
    // Neither a key nor the account key reached a file of the store.
    for name in ["data.sqlite", "data.sqlite-wal"] {
        if let Ok(bytes) = fs::read(second.account.directory.join(name)) {
            for secret in [&OTHER_DEVICE_KEY, ark.expose()] {
                assert!(!contains(&bytes, secret), "{name}");
            }
        }
    }
}

/// A secret store that cannot be read or written now (ABI 1.67): a new
/// join by approval creates no key and asks the service nothing; a check of
/// a request that waits leaves it waiting. Both answer
/// `DeviceKeyUnavailable`, and the same work goes on once the key can be
/// read.
#[test]
fn a_join_by_approval_whose_secret_store_cannot_be_read_asks_nothing() {
    let (mut first, _code) = Host::paired();
    let mut second = Host::second(&mut first);
    second.service.joins.now_ms = 1_796_379_072_000;
    let devices = second.service.devices.clone();
    second.cleanup.unavailable.insert("device key");
    let (asked, answer) = second.asks_approval();
    assert_eq!(asked, ["device key"]);
    assert_eq!(answer, JoinApproval::DeviceKeyUnavailable);
    assert!(second.service.joins.rows.is_empty());
    assert_eq!(second.service.devices, devices);
    assert_eq!(second.setup_state().stage, SetupStage::NotBegun);
    // The request, made with a readable store, waits through a check that
    // cannot read the key.
    second.cleanup.unavailable.clear();
    let (_, answer) = second.asks_approval();
    assert!(matches!(answer, JoinApproval::Waiting { .. }), "{answer:?}");
    second.cleanup.unavailable.insert("device key");
    let (asked, answer) = second.checks_approval();
    assert_eq!(asked, ["device key"]);
    assert_eq!(answer, JoinApproval::DeviceKeyUnavailable);
    assert_eq!(second.service.joins.rows.len(), 1);
    assert_eq!(second.setup_state().stage, SetupStage::AwaitingApproval);
    second.cleanup.unavailable.clear();
    let (asked, answer) = second.checks_approval();
    assert_eq!(
        asked,
        ["device key", "GET /keys/v1/join-requests/join-request-1"]
    );
    assert!(matches!(answer, JoinApproval::Waiting { .. }), "{answer:?}");
}

#[test]
fn a_request_goes_on_under_its_operation_after_a_lost_answer_and_a_remount() {
    let (mut first, _) = Host::paired();
    let mut second = Host::second(&mut first);
    // A legacy client of this device left an unbound request of its key:
    // it is withdrawn first.
    let public = DevicePrivateKey::from_bytes(&OTHER_DEVICE_KEY)
        .unwrap()
        .public_key()
        .unwrap();
    let body = serde_json::json!({
        "requesting_public_key": base64::engine::general_purpose::STANDARD.encode(public.as_bytes()),
        "name": NAME,
        "platform": "macos",
    });
    assert_eq!(
        served(&second.service.joins.post(body.to_string().as_bytes())).0,
        200
    );

    // The operation goes out and its answer is lost.
    let ticket = second
        .runtime
        .submit(
            second.handle,
            Work::JoinByApproval {
                store: second.store,
                name: NAME.into(),
                platform: "macos".into(),
            },
        )
        .unwrap();
    let (token, request) = second.runs_to_operation();
    assert!(request.path.starts_with("/keys/v1/join-operations/"));
    // The service took it all the same.
    second.served(&request);
    second.answer(token, HttpAnswer::NoResponse);
    let (_, completion) = second.runs(ticket);
    assert!(
        matches!(
            completion,
            Completion::JoinApproval(JoinApproval::Unavailable)
        ),
        "{completion:?}"
    );
    let rows = &second.service.joins.rows;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].status, "denied", "the legacy request is withdrawn");
    assert_eq!(second.setup_state().stage, SetupStage::AwaitingApproval);

    // After a remount the same operation goes out again, with the same
    // input: the service answers the same request, and no second one
    // exists.
    second.remount();
    let (asked, answer) = second.asks_approval();
    assert_eq!(
        asked,
        [
            "device key",
            request_name(&request).as_str(),
            "GET /keys/v1/join-requests/join-request-2"
        ]
    );
    assert!(matches!(answer, JoinApproval::Waiting { .. }), "{answer:?}");
    assert_eq!(second.service.joins.rows.len(), 2);

    // Another device denies.
    assert_eq!(second.legacy_resolves("join-request-2", None), 204);
    let (_, answer) = second.checks_approval();
    assert_eq!(answer, JoinApproval::Denied);
    assert_ne!(second.setup_state().stage, SetupStage::AwaitingApproval);
}

fn request_name(request: &http::Request) -> String {
    format!("PUT {}", request.path)
}

#[test]
fn a_withdrawn_request_is_never_opened() {
    let (mut first, code) = Host::paired();
    let ark = account_key(&first, &code);
    let mut second = Host::second(&mut first);
    let (asked, _) = second.asks_approval();
    let put = operation_path(&asked);

    // The withdrawal goes unanswered: the store's latch stands.
    let ticket = second
        .runtime
        .submit(
            second.handle,
            Work::CancelJoin {
                store: second.store,
            },
        )
        .unwrap();
    let (token, request) = second.runs_to_operation();
    assert_eq!(request_name(&request), put);
    second.answer(token, HttpAnswer::NoResponse);
    let (_, completion) = second.runs(ticket);
    assert!(
        matches!(
            completion,
            Completion::JoinCancellation(JoinCancellation::Unavailable)
        ),
        "{completion:?}"
    );
    // Another device approves meanwhile: the service still lists it.
    assert_eq!(second.legacy_approves(&ark), 204);
    // The latch holds: nothing reads or opens the approval.
    let (asked, answer) = second.checks_approval();
    assert!(asked.is_empty());
    assert_eq!(answer, JoinApproval::NothingStaged);
    assert_ne!(second.setup_state().stage, SetupStage::AwaitingApproval);
    // The cancellation finishes under the same operation.
    let (asked, answer) = second.withdraws_join();
    assert_eq!(asked, [put.as_str()]);
    assert_eq!(answer, JoinCancellation::Cancelled { registered: false });
    assert!(second.service.joins.rows[0].cancelled);
    assert!(second.store_holds_no_registration());

    // A new request, then withdrawn at once: the legacy approve finds
    // nothing waiting.
    let (_, answer) = second.asks_approval();
    assert!(matches!(answer, JoinApproval::Waiting { .. }), "{answer:?}");
    let (_, answer) = second.withdraws_join();
    assert_eq!(answer, JoinCancellation::Cancelled { registered: false });
    assert!(second.legacy_approves_nothing());
}

impl Host {
    /// Does everything that a work asks for up to the first request under
    /// a join operation, which it hands back unanswered.
    fn runs_to_operation(&mut self) -> (EffectToken, http::Request) {
        loop {
            match self.event() {
                Event::Effect {
                    token,
                    effect: Effect::Http(request),
                } => {
                    if request.method == Method::Put
                        && request.path.starts_with("/keys/v1/join-operations/")
                    {
                        return (token, request);
                    }
                    let answer = self.served(&request).1;
                    self.answer(token, answer);
                }
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        }
    }

    fn store_holds_no_registration(&mut self) -> bool {
        matches!(
            self.setup_state().stage,
            SetupStage::NotBegun | SetupStage::JoinRequired
        )
    }

    fn legacy_approves_nothing(&mut self) -> bool {
        let (_, body) = served(&self.service.joins.pending());
        serde_json::from_slice::<serde_json::Value>(&body).unwrap() == serde_json::json!([])
    }
}

#[test]
fn a_request_expires_and_a_full_account_takes_none() {
    let (mut first, _) = Host::paired();
    let mut second = Host::second(&mut first);
    // Three requests of other devices wait: this one is not taken, and
    // nothing is known of it.
    for _ in 0..3 {
        let body = br#"{"requesting_public_key":"AQID","name":"n","platform":"p"}"#;
        assert_eq!(served(&second.service.joins.post(body)).0, 200);
    }
    let (_, answer) = second.asks_approval();
    assert_eq!(answer, JoinApproval::TooManyPending);
    // Once they expired, the same operation is taken.
    second.service.joins.now_ms += 15 * 60 * 1000;
    let (asked, answer) = second.asks_approval();
    assert_eq!(asked.len(), 3, "{asked:?}");
    let JoinApproval::Waiting { expires_ms, .. } = answer else {
        panic!("{answer:?}")
    };
    assert_eq!(
        expires_ms,
        Some(second.service.joins.now_ms + 15 * 60 * 1000)
    );
    // Nobody approves in time.
    second.service.joins.now_ms += 15 * 60 * 1000;
    let (_, answer) = second.checks_approval();
    assert_eq!(answer, JoinApproval::Expired);
    assert_eq!(second.checks_approval().1, JoinApproval::NothingStaged);
    // A new request can be made.
    let (_, answer) = second.asks_approval();
    assert!(matches!(answer, JoinApproval::Waiting { .. }), "{answer:?}");
}

#[test]
fn a_device_whose_registration_ended_joins_again_by_approval() {
    // The device that created the account's keys registered; the service
    // then forgot it. Another device of the account is active.
    let (mut host, code) = Host::registered(&[("Default", "Person 1")]);
    let ark = account_key(&host, &code);
    host.service.devices.clear();
    host.service.devices.push(serde_json::json!({
        "device_key_id": "approver-0001",
        "public_key": base64::engine::general_purpose::STANDARD.encode([5; 32]),
        "name": "Other Mac",
        "platform": "macos",
        "status": "active",
        "ark_envelope": "AQID",
    }));
    assert_eq!(host.registers_device().1, DeviceRegistration::JoinRequired);
    assert_eq!(host.stage(), SetupStage::JoinRequired);
    // It asks, the other device approves, and it registers anew.
    let (_, answer) = host.asks_approval();
    assert!(matches!(answer, JoinApproval::Waiting { .. }), "{answer:?}");
    assert_eq!(host.legacy_approves_as(&ark, "approver-0001"), 204);
    assert_eq!(host.checks_approval().1, JoinApproval::Approved);
    let (_, outcome) = host.registers_device();
    assert_eq!(outcome, DeviceRegistration::Registered);
    let registered = host
        .service
        .devices
        .iter()
        .find(|device| device["device_key_id"] == id_of(DEVICE_KEY))
        .unwrap();
    assert_eq!(registered["name"], NAME);
}
