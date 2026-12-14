//! Asking to start sync over (ABI 1.64) on the real runtime path: a first
//! device that set the account up, a second device that is not set up, with
//! a store, a device key and a host of its own, and the synthetic key
//! service with the routes of a request to start over (sync-service
//! `b93d1a2`, checked against its SQL by
//! `the_asking_side_follows_the_recorded_service_rules`). The rows of the
//! Mac's tables (`docs/sync.md` at `3d5863f2`, "Starting over from a Mac
//! that is not set up for sync") are named where a test follows one.
use super::*;
use crate::{AccountKeys, Join, StartOverState};

const PENDING: &str = "GET /keys/v1/reset-requests/pending";
const HOUR: i64 = 60 * 60 * 1000;

/// A second device that is not set up, on the first's service with the
/// routes, on a host that offers the feature or not.
fn asker(first: &mut Host, offered: bool) -> Host {
    let mut second = Host::second(first);
    if offered {
        second.offers_start_over();
    }
    let joins = &mut second.service.joins;
    joins.now_ms = crate::wall_ms();
    joins.main = true;
    joins.reset_routes = true;
    second
}

impl Host {
    fn over(&mut self, work: Work) -> (Vec<String>, StartOverState) {
        let ticket = self.runtime.submit(self.handle, work).unwrap();
        match self.runs(ticket) {
            (asked, Completion::StartOver(answer)) => (asked, answer),
            (_, other) => panic!("{other:?}"),
        }
    }
    fn starts_over(&mut self) -> (Vec<String>, StartOverState) {
        let work = Work::StartOver {
            store: self.store,
            name: NAME.into(),
            platform: "macos".into(),
        };
        self.over(work)
    }
    fn reads_start_over(&mut self) -> (Vec<String>, StartOverState) {
        self.over(Work::ReadStartOver { store: self.store })
    }
    fn cancels_start_over(&mut self) -> (Vec<String>, StartOverState) {
        self.over(Work::CancelStartOver { store: self.store })
    }
    fn finishes_start_over(&mut self) -> (Vec<String>, StartOverState) {
        self.over(Work::FinishStartOver { store: self.store })
    }
    fn asks_for_keys(&mut self) -> (Vec<String>, AccountKeys) {
        let ticket = self.create_keys();
        match self.runs(ticket) {
            (asked, Completion::AccountKeys(answer)) => (asked, answer),
            (_, other) => panic!("{other:?}"),
        }
    }
    /// The store's record of the request, read from the mounted store.
    fn request_held(&mut self) -> bool {
        self.setup_state().stage == SetupStage::StartOverPending
    }
    /// The operation of the request that the service holds for this
    /// device's key.
    fn asked_operation(&self) -> String {
        let me = id_of(OTHER_DEVICE_KEY);
        self.service
            .joins
            .resets
            .iter()
            .rev()
            .find(|reset| reset.device_key_id == me)
            .unwrap()
            .operation
            .clone()
    }
}

fn put_of(operation: &str) -> String {
    format!("PUT /keys/v1/reset-requests/{operation}")
}
fn get_of(operation: &str) -> String {
    format!("GET /keys/v1/reset-requests/{operation}")
}
fn code() -> String {
    public(OTHER_DEVICE_KEY).verification_code()
}

/// The whole way: the account has keys, so the setup offers the join; the
/// device asks to start over after a fresh sign-in (the request with its
/// key, name and platform, journaled first), waits for the date (no keys
/// are made, no join is admitted, a Continue before the date deletes
/// nothing), and on the user's Continue after the date the account's data
/// is deleted; the first setup then makes new keys on this device. The Mac's
/// rows: "PUT 200 pending", "GET pending, before the date", "GET pending,
/// after the date", "execute 200".
#[test]
fn a_device_that_is_not_set_up_starts_over_on_its_continue_after_the_date() {
    let (mut first, _) = Host::paired();
    let mut second = asker(&mut first, true);
    let (_, keys) = second.asks_for_keys();
    assert_eq!(keys, AccountKeys::JoinRequired);

    let (asked, answer) = second.starts_over();
    let operation = second.asked_operation();
    assert_eq!(asked, ["device key", PENDING, put_of(&operation).as_str()]);
    let reset = second.reset(&operation);
    assert_eq!(reset.name, NAME);
    assert_eq!(reset.platform, "macos");
    assert_eq!(reset.key, public(OTHER_DEVICE_KEY).as_bytes().to_vec());
    assert_eq!(
        answer,
        StartOverState::Pending {
            execute_after_ms: reset.execute_after_ms,
            code: code(),
        }
    );
    assert!(second.request_held());

    // While it waits: no keys, no join, nothing asked of the service.
    let (asked, keys) = second.asks_for_keys();
    assert!(asked.is_empty());
    assert_eq!(keys, AccountKeys::StartOverPending);
    let (asked, joined) = second.joins("WRONG-CODE");
    assert!(asked.is_empty());
    assert_eq!(joined, Join::NotJoinable);
    let (asked, approval) = second.asks_approval();
    assert!(asked.is_empty());
    assert_eq!(approval, crate::JoinApproval::NotJoinable);

    // Continue before the date: read, and nothing deleted.
    let (asked, answer) = second.finishes_start_over();
    assert_eq!(asked, [get_of(&operation)]);
    assert_eq!(
        answer,
        StartOverState::TooEarly {
            execute_after_ms: Some(reset.execute_after_ms),
        }
    );
    let (asked, answer) = second.reads_start_over();
    assert_eq!(asked, [get_of(&operation)]);
    assert!(
        matches!(answer, StartOverState::Pending { .. }),
        "{answer:?}"
    );
    assert!(second.service.account.is_some());

    // After the date: ready, and a read never deletes.
    second
        .service
        .joins
        .move_date(&operation, -join_service::COOLING_OFF_MS - HOUR);
    let after = second.reset(&operation).execute_after_ms;
    let (asked, answer) = second.reads_start_over();
    assert_eq!(asked, [get_of(&operation)]);
    assert_eq!(
        answer,
        StartOverState::Ready {
            execute_after_ms: after,
            code: code(),
        }
    );
    assert!(second.service.account.is_some());

    // The user's Continue: the read that it starts, then the deletion.
    let (asked, answer) = second.finishes_start_over();
    assert_eq!(
        asked,
        [
            get_of(&operation),
            format!("POST /keys/v1/reset-requests/{operation}/execute"),
        ]
    );
    assert_eq!(answer, StartOverState::Executed);
    assert!(second.service.account.is_none());
    assert!(second.service.devices.is_empty());
    assert!(second.service.reset_marked);
    assert!(!second.request_held());
    // The body named this device.
    let body: serde_json::Value =
        serde_json::from_str(second.service.seen.last().unwrap()).unwrap();
    assert_eq!(body["device_key_id"], id_of(OTHER_DEVICE_KEY));

    // The first setup: the account is empty, and keys are made here.
    let (asked, keys) = second.asks_for_keys();
    assert_eq!(asked, ["GET /keys/v1/account", "device key"]);
    assert_eq!(keys, AccountKeys::RecoveryCode);
    // Nothing more about the request: it is over.
    let (asked, answer) = second.reads_start_over();
    assert_eq!(asked, ["device key", PENDING]);
    assert_eq!(answer, StartOverState::None);
}

/// A join by approval that waits is withdrawn first, as CancelJoin
/// withdraws it (the Mac withdraws its own join requests first); after the
/// deletion the store, which only ever asked to join, makes the account's
/// new keys.
#[test]
fn a_waiting_join_by_approval_is_withdrawn_first_and_the_first_setup_follows() {
    let (mut first, _) = Host::paired();
    let mut second = asker(&mut first, true);
    let (asked, waiting) = second.asks_approval();
    assert!(
        matches!(waiting, crate::JoinApproval::Waiting { .. }),
        "{waiting:?}"
    );
    let join_operation = asked
        .iter()
        .find(|name| name.starts_with("PUT /keys/v1/join-operations/"))
        .unwrap()
        .clone();
    let (asked, answer) = second.starts_over();
    let operation = second.asked_operation();
    assert_eq!(
        asked,
        [
            join_operation.as_str(),
            "device key",
            PENDING,
            put_of(&operation).as_str()
        ]
    );
    assert!(
        matches!(answer, StartOverState::Pending { .. }),
        "{answer:?}"
    );
    // The join request is withdrawn at the service.
    assert!(second.service.joins.rows.iter().any(|row| row.cancelled));
    second
        .service
        .joins
        .move_date(&operation, -join_service::COOLING_OFF_MS - HOUR);
    let (_, answer) = second.finishes_start_over();
    assert_eq!(answer, StartOverState::Executed);
    // The first setup to the end: the code, its confirmation, the
    // registration; the store mounts again with the ended join by approval
    // below the new keys.
    let code = second.code();
    let ticket = second.confirm_with_key(&code);
    second.serves_create();
    assert_eq!(second.recovery(ticket), Recovery::Confirmed);
    second.check_device();
    second.quiet();
    second.remount();
    assert_eq!(second.setup_state().stage, SetupStage::KeysConfirmed);
    assert!(second.service.account.is_some());
}

/// Another device lets this one join instead: the read finds the request
/// approved, the record is handed over to a join by approval of its join
/// row, and CheckJoinApproval opens the grant and stages the registration,
/// with the key state that the approver named. Nothing is deleted. The
/// Mac's row "GET approved".
#[test]
fn an_approval_lets_the_asking_device_join_instead_and_nothing_is_deleted() {
    let (mut first, code_text) = Host::paired();
    let ark = account_key(&first, &code_text);
    let mut second = asker(&mut first, true);
    second.service.adopt_key_states();
    let (_, answer) = second.starts_over();
    assert!(
        matches!(answer, StartOverState::Pending { .. }),
        "{answer:?}"
    );
    let operation = second.asked_operation();
    let join = second.reset(&operation).join;

    // The approving device seals the account key for the request's key and
    // names the account's key state, as a device on the core approves.
    let key = public(OTHER_DEVICE_KEY);
    let envelope = phi_core::keys::seal_device(ark.expose(), &key).unwrap();
    let state = second.service.key_state.clone().unwrap();
    let body = serde_json::json!({
        "granted_ark_envelope": base64::engine::general_purpose::STANDARD.encode(envelope),
        "resolved_by_device_key_id": id_of(DEVICE_KEY),
        "key_state_id": state,
    });
    assert_eq!(second.legacy_resolves(&join, Some(body.to_string())), 204);
    assert_eq!(second.reset(&operation).status, "approved");

    let (asked, answer) = second.reads_start_over();
    assert_eq!(asked, [get_of(&operation)]);
    assert_eq!(answer, StartOverState::Approved);
    assert!(!second.request_held());
    assert_eq!(second.setup_state().stage, SetupStage::AwaitingApproval);

    let (asked, answer) = second.checks_approval();
    assert_eq!(
        asked,
        [
            "device key".to_owned(),
            format!("GET /keys/v1/join-requests/{join}")
        ]
    );
    assert_eq!(answer, crate::JoinApproval::Approved);
    let (_, outcome) = second.registers_device();
    assert_eq!(outcome, DeviceRegistration::Registered);
    // The registration named the key state of the grant.
    let registered = second
        .service
        .seen
        .iter()
        .filter_map(|body| serde_json::from_str::<serde_json::Value>(body).ok())
        .find(|body| {
            body["device_key_id"] == id_of(OTHER_DEVICE_KEY) && body.get("ark_envelope").is_some()
        })
        .unwrap();
    assert_eq!(registered["key_state_id"], state.as_str());
    assert!(second.service.account.is_some());
    assert!(!second.service.reset_marked);
}

/// The service's refusals of a new request, each with what the Mac's table
/// says of its journal: one that alone went out is forgotten; a request for
/// an account without keys is forgotten at once and sends the device to
/// the first setup. Another device's waiting request is known from the
/// pending read, and no request is sent for it.
#[test]
fn refusals_of_a_new_request_forget_what_only_they_sent() {
    // A sign-in that is not recent ("PUT 403 stale_authentication"): the
    // host signs in again and asks once more, under a new operation.
    let (mut first, _) = Host::paired();
    let mut second = asker(&mut first, true);
    second.service.joins.stale_sign_in = true;
    let (asked, answer) = second.starts_over();
    assert_eq!(asked.len(), 3, "{asked:?}");
    assert_eq!(answer, StartOverState::StaleAuthentication);
    assert!(!second.request_held());
    assert!(second.service.joins.resets.is_empty());
    second.service.joins.stale_sign_in = false;
    let (_, answer) = second.starts_over();
    assert!(
        matches!(answer, StartOverState::Pending { .. }),
        "{answer:?}"
    );

    // A device of the account was active ("PUT 409 devices_active").
    let (mut first, _) = Host::paired();
    let mut second = asker(&mut first, true);
    let seen = second.service.joins.now_ms - 2 * HOUR;
    second.service.joins.activity = Some((seen, "Office Mac".into()));
    let (_, answer) = second.starts_over();
    assert_eq!(
        answer,
        StartOverState::DevicesActive {
            last_active_ms: Some(seen),
            device_name: Some("Office Mac".into()),
        }
    );
    assert!(!second.request_held());

    // The account knows this device's key ("PUT 400 device_known").
    let (mut first, _) = Host::paired();
    let mut second = asker(&mut first, true);
    second.service.devices.push(serde_json::json!({
        "device_key_id": id_of(OTHER_DEVICE_KEY), "status": "revoked",
    }));
    let (_, answer) = second.starts_over();
    assert_eq!(answer, StartOverState::DeviceKnown);
    assert!(!second.request_held());

    // The account has no keys ("PUT 404 account_not_found").
    let (mut first, _) = Host::paired();
    let mut second = asker(&mut first, true);
    second.service.account = None;
    let (_, answer) = second.starts_over();
    assert_eq!(answer, StartOverState::AccountEmpty);
    assert!(!second.request_held());

    // Another device's request waits: no request is sent.
    let (mut first, _) = Host::paired();
    let mut second = asker(&mut first, true);
    let other = public(LEGACY_KEY);
    let (operation, _) =
        second
            .service
            .joins
            .start_over(&other.id(), other.as_bytes().to_vec(), "Old Mac");
    let after = second.reset(&operation).execute_after_ms;
    let (asked, answer) = second.starts_over();
    assert_eq!(asked, ["device key", PENDING]);
    assert_eq!(
        answer,
        StartOverState::RequestExists {
            execute_after_ms: Some(after),
        }
    );
    assert!(!second.request_held());
}

/// A lost answer: the record stays, and the next command asks the service
/// about the operation before anything is sent again ("PUT no answer").
/// The service made it: the read answers, and no second request goes out.
/// The service did not: the same operation and input are sent again.
#[test]
fn a_lost_answer_is_asked_about_before_the_request_is_sent_again() {
    for made in [true, false] {
        let (mut first, _) = Host::paired();
        let mut second = asker(&mut first, true);
        second
            .service
            .scripted
            .push_back(("PUT /keys/v1/reset-requests/", 503, &b""[..]));
        let (asked, answer) = second.starts_over();
        assert_eq!(answer, StartOverState::Unavailable, "{made}");
        assert!(second.request_held(), "{made}");
        let put = asked.last().unwrap().clone();
        let operation = put["PUT /keys/v1/reset-requests/".len()..].to_owned();
        let sent = second.service.seen.last().unwrap().clone();
        if made {
            // The request arrived; only its answer was lost.
            let request = http::Request {
                method: Method::Put,
                path: put["PUT ".len()..].to_owned(),
                body: Some(Body::Json(sent.clone().into_bytes())),
            };
            second.service.answer(&request);
        }
        let (asked, answer) = second.reads_start_over();
        if made {
            assert_eq!(asked, [get_of(&operation)]);
        } else {
            assert_eq!(asked, [get_of(&operation), put.clone()]);
            assert_eq!(second.service.seen.last().unwrap(), &sent);
        }
        assert!(
            matches!(answer, StartOverState::Pending { .. }),
            "{answer:?}"
        );
        assert_eq!(second.service.joins.resets.len(), 1, "{made}");
        assert_eq!(second.asked_operation(), operation);
    }
}

/// Withdrawn by the requester ("cancel 200"): nothing is deleted, the
/// record goes, and the device can ask again at once. Declined by another
/// device ("GET denied"), and blocked by activity at the Continue
/// ("execute 409 devices_active"): the record goes and nothing is deleted.
#[test]
fn withdrawn_declined_and_blocked_requests_delete_nothing() {
    let (mut first, _) = Host::paired();
    let mut second = asker(&mut first, true);
    second.starts_over();
    let operation = second.asked_operation();
    let (asked, answer) = second.cancels_start_over();
    assert_eq!(
        asked,
        [format!("POST /keys/v1/reset-requests/{operation}/cancel")]
    );
    assert_eq!(answer, StartOverState::None);
    assert_eq!(second.reset(&operation).status, "cancelled");
    assert!(!second.request_held());
    let (_, answer) = second.starts_over();
    assert!(
        matches!(answer, StartOverState::Pending { .. }),
        "{answer:?}"
    );

    // Declined by another device.
    let operation = second.asked_operation();
    let body = serde_json::json!({ "device_key_id": id_of(DEVICE_KEY) }).to_string();
    let request = http::Request {
        method: Method::Post,
        path: format!("/keys/v1/reset-requests/{operation}/deny"),
        body: Some(Body::Json(body.into_bytes())),
    };
    second.service.answer(&request);
    let (_, answer) = second.reads_start_over();
    assert_eq!(answer, StartOverState::Denied);
    assert!(!second.request_held());

    // The decline of an enrolled device is activity of the account: a new
    // request is refused for now, and nothing is journaled.
    let (_, answer) = second.starts_over();
    assert!(
        matches!(answer, StartOverState::DevicesActive { .. }),
        "{answer:?}"
    );
    assert!(!second.request_held());

    // Blocked at the Continue: a device was seen since the request.
    let (mut first, _) = Host::paired();
    let mut second = asker(&mut first, true);
    let (_, answer) = second.starts_over();
    assert!(
        matches!(answer, StartOverState::Pending { .. }),
        "{answer:?}"
    );
    let operation = second.asked_operation();
    second
        .service
        .joins
        .move_date(&operation, -join_service::COOLING_OFF_MS - HOUR);
    let seen = second.service.joins.now_ms - HOUR;
    second.service.joins.activity = Some((seen, "Office Mac".into()));
    let (_, answer) = second.finishes_start_over();
    assert_eq!(
        answer,
        StartOverState::Blocked {
            last_active_ms: Some(seen),
            device_name: None,
        }
    );
    assert_eq!(second.reset(&operation).status, "blocked");
    assert!(second.service.account.is_some());
    assert!(!second.request_held());
    // Nothing more is sent: no command retries the deletion.
    let executions = |host: &Host| {
        host.service
            .requests
            .iter()
            .filter(|name| name.ends_with("/execute"))
            .count()
    };
    assert_eq!(executions(&second), 1);
    let (asked, answer) = second.finishes_start_over();
    assert!(asked.is_empty());
    assert_eq!(answer, StartOverState::None);
}

/// The device's own request at the service, of which the store holds no
/// record (a record that was lost, or a legacy client's of the same key
/// that an import did not carry), is taken in by the pending read and not
/// sent again; the Mac has no such step.
#[test]
fn the_devices_own_pending_request_is_found_without_a_record() {
    for read in [false, true] {
        let (mut first, _) = Host::paired();
        let mut second = asker(&mut first, true);
        let me = public(OTHER_DEVICE_KEY);
        let (operation, _) =
            second
                .service
                .joins
                .start_over(&me.id(), me.as_bytes().to_vec(), "Old Mac");
        let after = second.reset(&operation).execute_after_ms;
        let (asked, answer) = if read {
            second.reads_start_over()
        } else {
            second.starts_over()
        };
        assert_eq!(asked, ["device key", PENDING], "{read}");
        assert_eq!(
            answer,
            StartOverState::Pending {
                execute_after_ms: after,
                code: code(),
            }
        );
        assert!(second.request_held());
        assert_eq!(second.service.joins.resets.len(), 1);
        let (asked, _) = second.reads_start_over();
        assert_eq!(asked, [get_of(&operation)]);
    }
}

/// A secret store that cannot be read or written now (ABI 1.67): neither a
/// new request nor the search for the device's own pending request asks the
/// service anything, journals or creates anything. Both answer
/// `DeviceKeyUnavailable` (a missing key makes the search answer `None`),
/// and the same work goes on once the key can be read.
#[test]
fn a_secret_store_that_cannot_be_read_asks_and_journals_nothing() {
    let (mut first, _) = Host::paired();
    let mut second = asker(&mut first, true);
    second.cleanup.unavailable.insert("device key");
    for read in [false, true] {
        let (asked, answer) = if read {
            second.reads_start_over()
        } else {
            second.starts_over()
        };
        assert_eq!(asked, ["device key"], "{read}");
        assert_eq!(answer, StartOverState::DeviceKeyUnavailable, "{read}");
    }
    assert!(!second.request_held());
    assert!(second.service.joins.resets.is_empty());
    second.cleanup.unavailable.clear();
    let (asked, answer) = second.starts_over();
    let operation = second.asked_operation();
    assert_eq!(asked, ["device key", PENDING, put_of(&operation).as_str()]);
    assert!(
        matches!(answer, StartOverState::Pending { .. }),
        "{answer:?}"
    );
    assert!(second.request_held());
}

/// Without the host's flag nothing is offered and nothing is sent; with the
/// flag, an instance without the routes answers the pending read with a
/// bare 404 and nothing is journaled. The setup is as before in both. A
/// record that exists is followed on any host.
#[test]
fn without_the_feature_or_the_routes_nothing_is_asked_and_a_record_is_followed() {
    for offered in [false, true] {
        let (mut first, _) = Host::paired();
        let mut second = asker(&mut first, offered);
        second.service.joins.reset_routes = !offered;
        let (asked, answer) = second.starts_over();
        let expected: &[&str] = if offered {
            &["device key", PENDING]
        } else {
            &[]
        };
        assert_eq!(asked, expected, "{offered}");
        assert_eq!(answer, StartOverState::NotOffered);
        assert!(!second.request_held());
        let (asked, answer) = second.reads_start_over();
        let expected: &[&str] = if offered {
            &["device key", PENDING]
        } else {
            &[]
        };
        assert_eq!(asked, expected, "{offered}");
        assert_eq!(answer, StartOverState::None);
        let (_, keys) = second.asks_for_keys();
        assert_eq!(keys, AccountKeys::JoinRequired);
        assert!(
            second
                .service
                .requests
                .iter()
                .all(|name| !name.contains("/reset-requests/") || name == PENDING),
            "{:?}",
            second.service.requests
        );
    }
    // A record made where the feature was offered is followed on a host
    // that no longer offers it.
    let (mut first, _) = Host::paired();
    let mut second = asker(&mut first, true);
    second.starts_over();
    let operation = second.asked_operation();
    let closed = close(&second.runtime, second.handle);
    assert_eq!(closed.report, CloseReport::Clean);
    second.handle = second.runtime.open(second.account.config()).unwrap();
    second.store = match next(&second.runtime, second.handle) {
        Event::Mount(MountStatus::Ready { store, .. }) => store,
        other => panic!("{other:?}"),
    };
    second.revisions.clear();
    let (asked, answer) = second.reads_start_over();
    assert_eq!(asked, [get_of(&operation)]);
    assert!(
        matches!(answer, StartOverState::Pending { .. }),
        "{answer:?}"
    );
    let (asked, answer) = second.cancels_start_over();
    assert_eq!(asked.len(), 1);
    assert_eq!(answer, StartOverState::None);
}

/// A second device that asked to start over and that the first device let
/// join instead (the approving device seals the account key for the
/// request's key and names the account's key state): the read finds it
/// approved, the grant is opened, the device registered, the pairing merged
/// and sync unlocked, and an edit goes each way. Both are returned, and the
/// recovery code.
fn joined_instead_of_starting_over() -> (Host, Host, String) {
    let (mut first, code_text) = Host::paired();
    let ark = account_key(&first, &code_text);
    first.unlocks();
    let mut second = asker(&mut first, true);
    second.service.adopt_key_states();
    let (_, answer) = second.starts_over();
    assert!(
        matches!(answer, StartOverState::Pending { .. }),
        "{answer:?}"
    );
    let operation = second.asked_operation();
    let join = second.reset(&operation).join;
    let envelope = phi_core::keys::seal_device(ark.expose(), &public(OTHER_DEVICE_KEY)).unwrap();
    let body = serde_json::json!({
        "granted_ark_envelope": base64::engine::general_purpose::STANDARD.encode(envelope),
        "resolved_by_device_key_id": id_of(DEVICE_KEY),
        "key_state_id": second.service.key_state.clone().unwrap(),
    });
    assert_eq!(second.legacy_resolves(&join, Some(body.to_string())), 204);
    assert_eq!(second.reads_start_over().1, StartOverState::Approved);
    assert_eq!(second.checks_approval().1, crate::JoinApproval::Approved);
    assert_eq!(second.registers_device().1, DeviceRegistration::Registered);
    second.pairs_merging();
    second.unlocks();
    second.exchanges_edits(&mut first, "instead");
    (first, second, code_text)
}

/// Found on a device on 2026-12-08: a device that joined through an
/// approved request to start over, paired and synced, is removed. The
/// service's revocation succeeds, and the local cleanup must finish as it
/// does after an ordinary join by approval: the device is removed, has a new
/// key, and can join again.
#[test]
fn a_device_that_joined_instead_of_starting_over_is_removed() {
    let (mut first, mut second, code) = joined_instead_of_starting_over();
    let ticket = second.clean(crate::CleanupMode::RemoveThisDevice);
    let (asked, completion) = second.runs(ticket);
    let Completion::SyncCleanup(answer) = completion else {
        panic!("{completion:?} after {asked:?}")
    };
    assert_eq!(answer.outcome, crate::CleanupOutcome::DeviceRemoved);
    assert_ne!(second.key, OTHER_DEVICE_KEY);
    // It joins again with the recovery code and syncs.
    second.remount();
    assert_eq!(second.joins(&code).1, Join::Joined);
    assert_eq!(second.registers_device().1, DeviceRegistration::Registered);
    second.pairs_merging();
    second.unlocks();
    second.exchanges_edits(&mut first, "by code");
}

/// The neighbouring works after a join through an approved request to start
/// over: a second request that is approved again and a second removal (two
/// such approvals retired in one store), an ordinary join by approval after
/// it, and, each from a fresh join, the reconfiguration and the reset of
/// the account's sync data.
#[test]
fn every_later_lifecycle_work_follows_a_join_instead_of_starting_over() {
    let (mut first, mut second, code) = joined_instead_of_starting_over();
    let ark = account_key(&second, &code);
    assert_eq!(
        second
            .cleans(crate::CleanupMode::RemoveThisDevice)
            .1
            .outcome,
        crate::CleanupOutcome::DeviceRemoved
    );
    // The next mount, on a host that offers the feature.
    second.offers_start_over();

    // A second request, with the new key, approved again; the service asks
    // for a quiet account, and the first approval was its last activity.
    second.service.joins.now_ms = crate::wall_ms() + join_service::INACTIVITY_MS + HOUR;
    let (_, answer) = second.starts_over();
    assert!(
        matches!(answer, StartOverState::Pending { .. }),
        "{answer:?}"
    );
    let reset = second.service.joins.resets.last().unwrap().clone();
    assert_eq!(reset.device_key_id, public(second.key).id());
    let envelope = phi_core::keys::seal_device(ark.expose(), &public(second.key)).unwrap();
    let body = serde_json::json!({
        "granted_ark_envelope": base64::engine::general_purpose::STANDARD.encode(envelope),
        "resolved_by_device_key_id": id_of(DEVICE_KEY),
        "key_state_id": second.service.key_state.clone().unwrap(),
    });
    assert_eq!(
        second.legacy_resolves(&reset.join, Some(body.to_string())),
        204
    );
    assert_eq!(second.reads_start_over().1, StartOverState::Approved);
    assert_eq!(second.checks_approval().1, crate::JoinApproval::Approved);
    assert_eq!(second.registers_device().1, DeviceRegistration::Registered);
    second.pairs_merging();
    second.unlocks();
    second.exchanges_edits(&mut first, "again");
    second.remount();
    second.unlocks();
    assert_eq!(
        second
            .cleans(crate::CleanupMode::RemoveThisDevice)
            .1
            .outcome,
        crate::CleanupOutcome::DeviceRemoved
    );
    second.remount();

    // An ordinary join by approval follows.
    second.service.joins.now_ms = crate::wall_ms();
    let (_, waiting) = second.asks_approval();
    assert!(
        matches!(waiting, crate::JoinApproval::Waiting { .. }),
        "{waiting:?}"
    );
    assert_eq!(second.legacy_approves(&ark), 204);
    assert_eq!(second.checks_approval().1, crate::JoinApproval::Approved);
    assert_eq!(second.registers_device().1, DeviceRegistration::Registered);
    second.pairs_merging();
    second.unlocks();
    second.exchanges_edits(&mut first, "by approval");

    // The reconfiguration, from a fresh join instead of starting over.
    let (_, mut second, code) = joined_instead_of_starting_over();
    assert_eq!(
        second.cleans(crate::CleanupMode::Reconfigure).1.outcome,
        crate::CleanupOutcome::Reconfigured
    );
    second.remount();
    assert_eq!(second.joins(&code).1, Join::Joined);

    // The reset, as the account's last active device once the first is
    // removed; the first setup then makes the account's new keys here.
    let (mut first, mut second, _) = joined_instead_of_starting_over();
    second.hands_over(&mut first);
    assert_eq!(
        first.cleans(crate::CleanupMode::RemoveThisDevice).1.outcome,
        crate::CleanupOutcome::DeviceRemoved
    );
    first.hands_over(&mut second);
    assert_eq!(
        second
            .cleans(crate::CleanupMode::ResetAccountSyncData)
            .1
            .outcome,
        crate::CleanupOutcome::AccountSyncDataDeleted
    );
    second.remount();
    assert_eq!(second.asks_for_keys().1, AccountKeys::RecoveryCode);
}
