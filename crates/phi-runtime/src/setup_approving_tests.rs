//! Approving and denying the join of another device (ABI 1.60) on the real
//! runtime path: a first device whose sync is ready, the synthetic key
//! service (the join routes of sync-service `8c5b3d8`), and asking devices
//! of both kinds: one that acts as the legacy Mac client acts
//! (`POST /keys/v1/join-requests`, the grant opened with its device key,
//! `POST /keys/v1/devices`), and a second device on the core.
use super::*;
use crate::{JoinApproval, JoinRequestDecision, JoinRequests};
use phi_core::keys::DevicePublicKey;

/// The device key of the legacy asking device.
const LEGACY_KEY: [u8; 32] = [77; 32];

fn public(key: [u8; 32]) -> DevicePublicKey {
    DevicePrivateKey::from_bytes(&key)
        .unwrap()
        .public_key()
        .unwrap()
}

fn encoded(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

impl Host {
    pub(super) fn lists_requests(&mut self) -> JoinRequests {
        let work = Work::ListJoinRequests { store: self.store };
        let ticket = self.runtime.submit(self.handle, work).unwrap();
        match self.runs(ticket) {
            (asked, Completion::JoinRequests(answer)) => {
                assert_eq!(asked, ["GET /keys/v1/join-requests?status=pending"]);
                answer
            }
            (_, other) => panic!("{other:?}"),
        }
    }

    pub(super) fn decides(
        &mut self,
        request_id: &str,
        code: Option<&str>,
    ) -> (Vec<String>, JoinRequestDecision) {
        let work = match code {
            Some(code) => Work::ApproveJoinRequest {
                store: self.store,
                request_id: request_id.into(),
                code: code.into(),
            },
            None => Work::DenyJoinRequest {
                store: self.store,
                request_id: request_id.into(),
            },
        };
        let ticket = self.runtime.submit(self.handle, work).unwrap();
        match self.runs(ticket) {
            (asked, Completion::JoinRequestDecision(answer)) => (asked, answer),
            (_, other) => panic!("{other:?}"),
        }
    }

    /// A legacy client asks to join with `key`: `POST /keys/v1/join-requests`.
    fn legacy_asks(&mut self, key: [u8; 32]) -> String {
        let body = serde_json::json!({
            "requesting_public_key": encoded(public(key).as_bytes()),
            "name": "Old Mac",
            "platform": "macos",
        });
        let answer = self.service.joins.post(body.to_string().as_bytes());
        let HttpAnswer::Response {
            status: 200, body, ..
        } = answer
        else {
            panic!("{answer:?}")
        };
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn row(&self, request_id: &str) -> crate::tests::setup::join_service::Row {
        self.service
            .joins
            .rows
            .iter()
            .find(|row| row.request_id == request_id)
            .unwrap()
            .clone()
    }
}

#[test]
fn a_legacy_device_asks_and_a_device_on_the_core_approves() {
    let (mut first, code) = Host::paired();
    let ark = account_key(&first, &code);
    first.unlocks();
    first.service.joins.now_ms = crate::wall_ms();
    let request = first.legacy_asks(LEGACY_KEY);
    // The list shows it with the code that the legacy device shows.
    let JoinRequests::Listed { requests: list, .. } = first.lists_requests() else {
        panic!()
    };
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].request_id, request);
    assert_eq!(list[0].name, "Old Mac");
    assert_eq!(
        list[0].verification_code,
        public(LEGACY_KEY).verification_code()
    );
    assert_eq!(list[0].expires_ms, list[0].created_ms + 15 * 60 * 1000);
    // Approved with that code: the request is read again, then approved.
    let devices = first.service.devices.clone();
    let (asked, answer) = first.decides(&request, Some(&list[0].verification_code));
    assert_eq!(
        asked,
        [
            format!("GET /keys/v1/join-requests/{request}"),
            format!("POST /keys/v1/join-requests/{request}/approve"),
        ]
    );
    assert_eq!(answer, JoinRequestDecision::Approved);
    assert_eq!(first.service.devices, devices);
    let row = first.row(&request);
    assert_eq!(row.status, "approved");
    assert_eq!(row.resolved_by.as_deref(), Some(id_of(DEVICE_KEY).as_str()));
    // The legacy device opens the grant with its key: the account key.
    let opened = open_device_key(
        &row.envelope,
        &DevicePrivateKey::from_bytes(&LEGACY_KEY).unwrap(),
    )
    .unwrap();
    assert_eq!(opened.expose(), ark.expose());
    // It is no longer listed; a second approve finds it resolved.
    assert_eq!(
        first.lists_requests(),
        JoinRequests::Listed {
            requests: Vec::new(),
            start_over: None
        }
    );
    let (asked, answer) = first.decides(&request, Some(&list[0].verification_code));
    assert_eq!(asked.len(), 1);
    assert_eq!(answer, JoinRequestDecision::AlreadyResolved);
    assert_eq!(
        close(&first.runtime, first.handle).report,
        CloseReport::Clean
    );
    for name in ["data.sqlite", "data.sqlite-wal"] {
        if let Ok(bytes) = fs::read(first.account.directory.join(name)) {
            assert!(!contains(&bytes, ark.expose()), "{name}");
            assert!(!contains(&bytes, &row.envelope), "{name}");
        }
    }
}

#[test]
fn an_approve_seals_nothing_for_a_request_that_is_not_the_one_compared() {
    let (mut first, _) = Host::paired();
    // Not ready: nothing is read or sent.
    first.service.joins.now_ms = crate::wall_ms();
    let request = first.legacy_asks(LEGACY_KEY);
    let code = public(LEGACY_KEY).verification_code();
    let (asked, answer) = first.decides(&request, Some(&code));
    assert!(asked.is_empty());
    assert_eq!(answer, JoinRequestDecision::NotReady);
    first.unlocks();
    // Another code than the request's: read, nothing sealed or sent.
    let (asked, answer) = first.decides(&request, Some("AAAA-AAAA"));
    assert_eq!(asked.len(), 1);
    assert_eq!(answer, JoinRequestDecision::Changed);
    assert_eq!(first.row(&request).status, "pending");
    // A request of this device's own key, and one whose key is no device
    // key, are not listed; the own one is refused.
    let own = first.legacy_asks(DEVICE_KEY);
    let short = br#"{"requesting_public_key":"AQID","name":"n","platform":"p"}"#;
    assert!(matches!(
        first.service.joins.post(short),
        HttpAnswer::Response { status: 200, .. }
    ));
    let JoinRequests::Listed { requests: list, .. } = first.lists_requests() else {
        panic!()
    };
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].request_id, request);
    let (_, answer) = first.decides(&own, Some(&public(DEVICE_KEY).verification_code()));
    assert_eq!(answer, JoinRequestDecision::Changed);
    // Expired by the service's clock: nothing is sent.
    first.service.joins.now_ms += 15 * 60 * 1000;
    let (asked, answer) = first.decides(&request, Some(&code));
    assert_eq!(asked.len(), 1);
    assert_eq!(answer, JoinRequestDecision::Expired);
    // A request that another device approved meanwhile is resolved.
    let other = first.legacy_asks(LEGACY_KEY);
    let approve = serde_json::json!({
        "granted_ark_envelope": "AQID",
        "resolved_by_device_key_id": id_of(DEVICE_KEY),
    });
    let devices = first.service.devices.clone();
    first
        .service
        .joins
        .resolve(&other, approve.to_string().as_bytes(), true, |id| {
            let known = devices.iter().any(|device| device["device_key_id"] == id);
            (known, known)
        });
    let (asked, answer) = first.decides(&other, Some(&code));
    assert_eq!(asked.len(), 1);
    assert_eq!(answer, JoinRequestDecision::AlreadyResolved);
}

#[test]
fn a_lost_answer_of_a_decision_is_settled_by_reading_the_request() {
    let (mut first, _) = Host::paired();
    first.unlocks();
    first.service.joins.now_ms = crate::wall_ms();
    let code = public(LEGACY_KEY).verification_code();
    // The approve reaches the service and its answer is lost.
    let request = first.legacy_asks(LEGACY_KEY);
    let ticket = first
        .runtime
        .submit(
            first.handle,
            Work::ApproveJoinRequest {
                store: first.store,
                request_id: request.clone(),
                code: code.clone(),
            },
        )
        .unwrap();
    let (token, sent) = first.runs_to_decision();
    first.served(&sent);
    first.answer(token, HttpAnswer::NoResponse);
    let (asked, completion) = first.runs(ticket);
    assert_eq!(asked, [format!("GET /keys/v1/join-requests/{request}")]);
    assert!(
        matches!(
            completion,
            Completion::JoinRequestDecision(JoinRequestDecision::Approved)
        ),
        "{completion:?}"
    );
    // The deny's answer is lost before it reached the service: nothing is
    // known, and the deny again denies.
    let request = first.legacy_asks(LEGACY_KEY);
    let ticket = first
        .runtime
        .submit(
            first.handle,
            Work::DenyJoinRequest {
                store: first.store,
                request_id: request.clone(),
            },
        )
        .unwrap();
    let (token, _) = first.runs_to_decision();
    first.answer(token, HttpAnswer::NoResponse);
    let (_, completion) = first.runs(ticket);
    assert!(
        matches!(
            completion,
            Completion::JoinRequestDecision(JoinRequestDecision::Unavailable)
        ),
        "{completion:?}"
    );
    let (asked, answer) = first.decides(&request, None);
    assert_eq!(
        asked,
        [format!("POST /keys/v1/join-requests/{request}/deny")]
    );
    assert_eq!(answer, JoinRequestDecision::Denied);
    assert_eq!(first.row(&request).status, "denied");
}

impl Host {
    /// Does everything up to the decision (`POST …/approve` or `…/deny`),
    /// which it hands back unanswered.
    fn runs_to_decision(&mut self) -> (EffectToken, http::Request) {
        loop {
            match self.event() {
                Event::Effect {
                    token,
                    effect: Effect::Http(request),
                } => {
                    if request.method == Method::Post
                        && request.path.starts_with("/keys/v1/join-requests/")
                    {
                        return (token, request);
                    }
                    let answer = self.served(&request).1;
                    self.answer(token, answer);
                }
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                Event::Sync(status) => self.statuses.push(status),
                other => panic!("{other:?}"),
            }
        }
    }
}

#[test]
fn a_device_on_the_core_asks_and_another_on_the_core_approves() {
    let (mut first, _) = Host::paired();
    first.unlocks();
    let mut second = Host::second(&mut first);
    second.service.joins.now_ms = crate::wall_ms();
    let (_, answer) = second.asks_approval();
    let JoinApproval::Waiting { code, .. } = answer else {
        panic!("{answer:?}")
    };
    // The first device lists the request of the second with the same code,
    // and approves it.
    first.service = std::mem::take(&mut second.service);
    first.sync = std::mem::take(&mut second.sync);
    let JoinRequests::Listed { requests: list, .. } = first.lists_requests() else {
        panic!()
    };
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].verification_code, code);
    assert_eq!(list[0].name, NAME);
    let (_, decision) = first.decides(&list[0].request_id, Some(&code));
    assert_eq!(decision, JoinRequestDecision::Approved);
    second.service = std::mem::take(&mut first.service);
    second.sync = std::mem::take(&mut first.sync);
    // The second device opens the approval and registers.
    assert_eq!(second.checks_approval().1, JoinApproval::Approved);
    let (_, outcome) = second.registers_device();
    assert_eq!(outcome, DeviceRegistration::Registered);
    assert_eq!(second.service.devices.len(), 2);
}

#[path = "setup_key_state_tests.rs"]
mod key_state;

#[path = "setup_start_over_tests.rs"]
mod start_over;
