//! Answering a request to start sync over (ABI 1.61) on the real runtime
//! path: a first device whose sync is ready, the synthetic key service with
//! the routes of a request to start over (sync-service `b93d1a2`), and a
//! device that is not set up asking as the Mac client does. A host that
//! offers the feature (`Policy::start_over_requests`) gets the request apart
//! from the ordinary join requests, its decline goes to the request's own
//! route as this device's answer, and its approval is checked against the
//! pending request; a host that does not, or an instance without the
//! routes, sees everything as before.
use super::*;

#[path = "setup_asking_start_over_tests.rs"]
mod asking;

impl Host {
    /// Mounts the store again with a host that offers the feature.
    fn offers_start_over(&mut self) {
        let closed = close(&self.runtime, self.handle);
        assert_eq!(closed.report, CloseReport::Clean);
        let mut config = self.account.config();
        config.policy.start_over_requests = true;
        self.handle = self.runtime.open(config).unwrap();
        self.store = match next(&self.runtime, self.handle) {
            Event::Mount(MountStatus::Ready { store, .. }) => store,
            other => panic!("{other:?}"),
        };
        self.revisions.clear();
    }

    /// Lists the join requests; returns what it asked of the service too.
    fn lists(&mut self) -> (Vec<String>, JoinRequests) {
        let work = Work::ListJoinRequests { store: self.store };
        let ticket = self.runtime.submit(self.handle, work).unwrap();
        match self.runs(ticket) {
            (asked, Completion::JoinRequests(answer)) => (asked, answer),
            (_, other) => panic!("{other:?}"),
        }
    }

    /// A device that is not set up, with the legacy device key, asks to
    /// start over. Returns the operation and its join row.
    fn asks_to_start_over(&mut self) -> (String, String) {
        self.service.joins.now_ms = crate::wall_ms();
        self.service.joins.main = true;
        self.service.joins.reset_routes = true;
        let key = public(LEGACY_KEY);
        self.service
            .joins
            .start_over(&key.id(), key.as_bytes().to_vec(), "Old Mac")
    }

    fn reset(&self, operation: &str) -> crate::tests::setup::join_service::Reset {
        self.service
            .joins
            .resets
            .iter()
            .find(|reset| reset.operation == operation)
            .unwrap()
            .clone()
    }
}

/// A first device, paired and unlocked, on a host that offers the feature
/// or not.
fn ready(offered: bool) -> Host {
    let (mut first, _) = Host::paired();
    if offered {
        first.offers_start_over();
    }
    first.unlocks();
    first
}

const PENDING: &str = "GET /keys/v1/reset-requests/pending";
const LIST: &str = "GET /keys/v1/join-requests?status=pending";

/// The request's join row is listed apart, with its code, its date and
/// whether it can still be approved; an ordinary join request beside it is
/// listed as before. The pending request is read before the list.
#[test]
fn a_request_to_start_over_is_listed_apart_from_the_ordinary_joins() {
    let mut first = ready(true);
    let (_, join) = first.asks_to_start_over();
    let ordinary = first.legacy_asks([78; 32]);
    let (asked, answer) = first.lists();
    assert_eq!(asked, [PENDING, LIST]);
    let JoinRequests::Listed {
        requests,
        start_over: Some(start_over),
    } = answer
    else {
        panic!("{answer:?}")
    };
    assert_eq!(
        requests
            .iter()
            .map(|item| item.request_id.as_str())
            .collect::<Vec<_>>(),
        [ordinary.as_str()]
    );
    assert_eq!(start_over.join_request_id, join);
    assert_eq!(start_over.name, "Old Mac");
    assert_eq!(
        start_over.verification_code,
        public(LEGACY_KEY).verification_code()
    );
    let reset = first.reset(&first.service.joins.resets[0].operation.clone());
    assert_eq!(start_over.created_ms, reset.created_ms);
    assert_eq!(start_over.execute_after_ms, reset.execute_after_ms);
    assert!(start_over.approvable);
}

/// The decline of a request to start over goes to the request's own route
/// with this device's ID, and the service records it as this device's
/// answer on the request and on its join row; the host is told so that it
/// can warn the user. The join route, which records no answer, is not used.
#[test]
fn a_decline_goes_to_the_request_and_is_recorded_as_this_devices() {
    let mut first = ready(true);
    let (operation, join) = first.asks_to_start_over();
    let (asked, answer) = first.decides(&join, None);
    assert_eq!(
        asked,
        [
            PENDING.to_owned(),
            format!("POST /keys/v1/reset-requests/{operation}/deny"),
        ]
    );
    assert_eq!(answer, JoinRequestDecision::DeclinedStartOver);
    let me = id_of(DEVICE_KEY);
    let reset = first.reset(&operation);
    assert_eq!(reset.status, "denied");
    assert_eq!(reset.resolved_by.as_deref(), Some(me.as_str()));
    let row = first.row(&join);
    assert_eq!(row.status, "denied");
    assert_eq!(row.resolved_by.as_deref(), Some(me.as_str()));
    // Declined again: no request waits, so the join row is denied as an
    // ordinary one, which is denied already; the answer recorded stays.
    let (_, answer) = first.decides(&join, None);
    assert_eq!(answer, JoinRequestDecision::Denied);
    assert_eq!(
        first.reset(&operation).resolved_by.as_deref(),
        Some(me.as_str())
    );
}

/// Past its date the request's join row no longer waits: the request is
/// listed as one that can only be declined, an approval is refused before
/// anything is sealed, and the decline still goes to the request.
#[test]
fn past_its_date_a_request_to_start_over_can_only_be_declined() {
    let mut first = ready(true);
    let (operation, join) = first.asks_to_start_over();
    first.service.joins.move_date(
        &operation,
        -crate::tests::setup::join_service::COOLING_OFF_MS - 60 * 60 * 1000,
    );
    let (_, answer) = first.lists();
    let JoinRequests::Listed {
        requests,
        start_over: Some(start_over),
    } = answer
    else {
        panic!("{answer:?}")
    };
    assert!(requests.is_empty());
    assert_eq!(start_over.join_request_id, join);
    assert!(!start_over.approvable);
    let code = public(LEGACY_KEY).verification_code();
    let (asked, answer) = first.decides(&join, Some(&code));
    assert_eq!(asked, [PENDING]);
    assert_eq!(answer, JoinRequestDecision::Expired);
    let (_, answer) = first.decides(&join, None);
    assert_eq!(answer, JoinRequestDecision::DeclinedStartOver);
    assert_eq!(first.reset(&operation).status, "denied");
}

/// The approval of a request to start over's join row is checked against
/// the pending request as well as against the compared code: it lets the
/// asking device join, approved by this device, and nothing is deleted.
/// When the pending request and the join row disagree on the asking key,
/// nothing is sealed or sent; a pending read that fails decides nothing.
#[test]
fn an_approval_is_checked_against_the_pending_request() {
    let mut first = ready(true);
    let (operation, join) = first.asks_to_start_over();
    let code = public(LEGACY_KEY).verification_code();
    let (asked, answer) = first.decides(&join, Some(&code));
    assert_eq!(
        asked,
        [
            PENDING.to_owned(),
            format!("GET /keys/v1/join-requests/{join}"),
            format!("POST /keys/v1/join-requests/{join}/approve"),
        ]
    );
    assert_eq!(answer, JoinRequestDecision::Approved);
    let me = id_of(DEVICE_KEY);
    let reset = first.reset(&operation);
    assert_eq!(reset.status, "approved");
    assert_eq!(reset.resolved_by.as_deref(), Some(me.as_str()));

    // The join row carries another key than the pending request names: the
    // code compared is the join row's, but nothing is approved.
    let mut first = ready(true);
    let (_, join) = first.asks_to_start_over();
    let other = public([79; 32]);
    let index = first
        .service
        .joins
        .rows
        .iter()
        .position(|row| row.request_id == join)
        .unwrap();
    first.service.joins.rows[index].key = other.as_bytes().to_vec();
    let (asked, answer) = first.decides(&join, Some(&other.verification_code()));
    assert_eq!(
        asked,
        [
            PENDING.to_owned(),
            format!("GET /keys/v1/join-requests/{join}")
        ]
    );
    assert_eq!(answer, JoinRequestDecision::Changed);
    assert_eq!(first.row(&join).status, "pending");

    // The pending read fails: nothing is decided, either way.
    for code in [Some(code.as_str()), None] {
        first.service.scripted.push_back((PENDING, 503, &b""[..]));
        let (asked, answer) = first.decides(&join, code);
        assert_eq!(asked, [PENDING]);
        assert_eq!(answer, JoinRequestDecision::Unavailable);
    }
    assert_eq!(first.row(&join).status, "pending");
}

/// A host that does not offer the feature, and an instance without the
/// routes: the request's join row is an ordinary join request, listed,
/// approved and denied through the join routes as before. Without the
/// host's flag nothing more is asked; with it, an instance without the
/// routes answers the one pending read with a 404 and nothing changes.
#[test]
fn without_the_feature_or_the_routes_everything_is_as_before() {
    for offered in [false, true] {
        let mut first = ready(offered);
        let (operation, join) = first.asks_to_start_over();
        // An instance without the routes (with the host's flag only).
        first.service.joins.reset_routes = !offered;
        let before: &[&str] = if offered { &[PENDING, LIST] } else { &[LIST] };
        let (asked, answer) = first.lists();
        assert_eq!(asked, before, "{offered}");
        let JoinRequests::Listed {
            requests,
            start_over: None,
        } = answer
        else {
            panic!("{answer:?}")
        };
        assert_eq!(
            requests
                .iter()
                .map(|item| item.request_id.as_str())
                .collect::<Vec<_>>(),
            [join.as_str()]
        );
        let (asked, answer) = first.decides(&join, None);
        let deny = format!("POST /keys/v1/join-requests/{join}/deny");
        if offered {
            assert_eq!(asked, [PENDING.to_owned(), deny], "{offered}");
        } else {
            assert_eq!(asked, [deny], "{offered}");
        }
        assert_eq!(answer, JoinRequestDecision::Denied);
        // The join route ends the request with no answer recorded.
        let reset = first.reset(&operation);
        assert_eq!(reset.status, "denied");
        assert_eq!(reset.resolved_by.as_deref(), Some(""));
        assert!(
            first
                .service
                .requests
                .iter()
                .all(|request| !request.contains("/reset-requests/") || request == PENDING),
            "{:?}",
            first.service.requests
        );
        if !offered {
            assert!(
                first
                    .service
                    .requests
                    .iter()
                    .all(|request| !request.contains("/reset-requests/")),
                "{:?}",
                first.service.requests
            );
        }
    }
}
