use super::*;
use phi_core::sync::schedule::{Demand, Error as ScheduleError, Wake};

const DATE: &str = "Sun, 06 Nov 1994 08:49:37 GMT";
const DATE_MS: i64 = 784_111_777_000;

#[test]
fn only_valid_current_http_200_responses_persist_clock_measurements() {
    for variant in 0..5 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = begin(&mut store, &private, &proof);
        let a = store.issue_sync_pull(store.token(), &h).unwrap();
        let original = store.control.state().unwrap();
        let mut body = page(b"dated", false, &[]);
        if variant == 1 {
            body = b"malformed protobuf".to_vec();
        }
        if variant == 2 {
            body.extend(int(4, 5));
        }
        if variant == 3 {
            body.extend(int(4, 2));
        }
        let result = store.finish_sync_pull(
            a,
            HttpResponse {
                status: if variant == 4 { 500 } else { 200 },
                body: &body,
                headers: &[("Date", DATE)],
                received: ReceivedAt {
                    wall_ms: DATE_MS + 600_001,
                    monotonic_ms: 10,
                },
            },
            &private,
        );
        assert_eq!(result.is_ok(), variant == 0);
        let next = store.control.state().unwrap();
        if matches!(variant, 0 | 2 | 3) {
            assert_eq!(next.wall_offset, -600_001);
            assert_eq!(next.measurement, Some((DATE_MS, DATE_MS + 600_001)));
        } else {
            assert_eq!(next.wall_offset, original.wall_offset);
            assert_eq!(next.measurement, original.measurement);
        }
        assert!(next.high_water >= original.high_water);
        let expected = next.measurement;
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(store.control.state().unwrap().measurement, expected);
    }
}

#[test]
fn a_429_preserves_the_exact_uncertain_request_and_user_demand_cannot_bypass_retry_after() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    seed(&mut store);
    let h = start(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 161);
    let original = journal(&store, 161).artifact.record().clone();
    let measurement = store.control.state().unwrap().measurement;
    assert_eq!(
        store
            .finish_sync_commit(
                a,
                HttpResponse {
                    status: 429,
                    body: b"proxy rate limited",
                    headers: &[
                        ("Date", DATE),
                        ("Retry-After", "Sun, 06 Nov 1994 08:50:37 GMT")
                    ],
                    received: ReceivedAt {
                        wall_ms: 0,
                        monotonic_ms: 10
                    }
                }
            )
            .unwrap(),
        publish::Progress::RetryLater
    );
    assert_eq!(journal(&store, 161).status, journal::Status::OutcomeUnknown);
    assert_eq!(journal(&store, 161).artifact.record(), &original);
    assert_eq!(store.control.state().unwrap().measurement, measurement);
    assert_eq!(
        store
            .request_sync(store.token(), 100, Demand::User)
            .unwrap(),
        Wake::At(60_010)
    );
    assert!(matches!(
        store.begin_sync_round(store.token(), domain(), &proof, &private, 100),
        Err(Error::SyncSchedule(ScheduleError::TooEarly(60_010)))
    ));
    store
        .request_sync(store.token(), 60_010, Demand::User)
        .unwrap();
    let h = start(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 162);
    assert_eq!(a.body(), original.exact_request);
    assert_eq!(
        store
            .finish_sync_commit(
                a,
                HttpResponse {
                    status: 200,
                    body: &response(1, "server", 1),
                    headers: &[("Date", DATE)],
                    received: ReceivedAt {
                        wall_ms: DATE_MS + 10,
                        monotonic_ms: 60_011
                    }
                }
            )
            .unwrap(),
        publish::Progress::Accepted
    );
    assert_eq!(store.control.state().unwrap().wall_offset, 0);
    assert_eq!(
        store.control.state().unwrap().measurement,
        Some((DATE_MS, DATE_MS + 10))
    );
}

#[test]
fn retry_after_is_latched_before_a_response_journal_write_can_fail() {
    for failure in [Failure::Row, Failure::Sequence] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        seed(&mut store);
        let h = start(&mut store, &private, &proof);
        let a = issue(&mut store, &h, &private, 161);
        let exact = journal(&store, 161).artifact.record().clone();
        store.failure = Some(failure);
        assert!(
            store
                .finish_sync_commit(
                    a,
                    HttpResponse {
                        status: 503,
                        body: b"unavailable",
                        headers: &[("Retry-After", "120")],
                        received: ReceivedAt {
                            wall_ms: 0,
                            monotonic_ms: 10
                        }
                    }
                )
                .is_err()
        );
        store.failure = None;
        assert_eq!(
            store.request_sync(store.token(), 20, Demand::User).unwrap(),
            Wake::At(120_010)
        );
        assert_eq!(journal(&store, 161).artifact.record(), &exact);
        assert_eq!(journal(&store, 161).status, journal::Status::OutcomeUnknown);
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(journal(&store, 161).artifact.record(), &exact);
    }
}

#[test]
fn old_callbacks_cannot_set_clock_correction_or_rate_limits_for_a_new_round() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    let old = store.issue_sync_pull(store.token(), &h).unwrap();
    store.end_sync_round(store.token(), &h, 1).unwrap();
    store.request_sync(store.token(), 2, Demand::User).unwrap();
    let h = begin(&mut store, &private, &proof);
    let before = store.control.state().unwrap();
    assert!(matches!(
        store.finish_sync_pull(
            old,
            HttpResponse {
                status: 429,
                body: b"old",
                headers: &[("Date", DATE), ("Retry-After", "999")],
                received: ReceivedAt {
                    wall_ms: 0,
                    monotonic_ms: 100
                }
            },
            &private
        ),
        Err(Error::StaleSession)
    ));
    assert_eq!(store.control.state().unwrap(), before);
    assert_eq!(store.sync_session.observed_time(), 2);
    finish(&mut store, &h, &private, &page(b"current", false, &[])).unwrap();
    store.end_sync_round(store.token(), &h, 3).unwrap();
    assert_eq!(store.sync_wake(store.token(), 3).unwrap(), Wake::At(60_000));
}

#[test]
fn invalid_or_zero_retry_after_keeps_a_minimum_delay_without_advancing_a_pull_marker() {
    for header in ["", "invalid", "0"] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = begin(&mut store, &private, &proof);
        let a = store.issue_sync_pull(store.token(), &h).unwrap();
        let before = store.sync_state(store.token()).unwrap();
        assert!(matches!(
            store.finish_sync_pull(
                a,
                HttpResponse {
                    status: 429,
                    body: b"limited",
                    headers: &[("Retry-After", header)],
                    received: ReceivedAt {
                        wall_ms: 0,
                        monotonic_ms: 10
                    }
                },
                &private
            ),
            Err(Error::SyncHttp(429))
        ));
        assert_eq!(store.sync_state(store.token()).unwrap(), before);
        assert_eq!(
            store.request_sync(store.token(), 20, Demand::User).unwrap(),
            Wake::At(5010)
        );
    }
}

#[test]
fn an_observed_birthday_reset_stays_latched_even_if_clock_persistence_fails_first() {
    for commit in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        seed(&mut store);
        let h = if commit {
            start(&mut store, &private, &proof)
        } else {
            begin(&mut store, &private, &proof)
        };
        let fault = Connection::open(f.dir.join("control.sqlite")).unwrap();
        fault.execute_batch("CREATE TRIGGER fail_measurement BEFORE UPDATE OF measured_server ON control_meta BEGIN SELECT RAISE(ABORT,'synthetic clock fault'); END").unwrap();
        let body = [int(4, 2), bytes(6, b"birthday")].concat();
        let r = HttpResponse {
            status: 200,
            body: &body,
            headers: &[("Date", DATE)],
            received: ReceivedAt {
                wall_ms: 0,
                monotonic_ms: 1,
            },
        };
        let result = if commit {
            let a = issue(&mut store, &h, &private, 161);
            store.finish_sync_commit(a, r).map(|_| ())
        } else {
            let a = store.issue_sync_pull(store.token(), &h).unwrap();
            store.finish_sync_pull(a, r, &private).map(|_| ())
        };
        assert!(result.is_err());
        fault
            .execute_batch("DROP TRIGGER fail_measurement")
            .unwrap();
        assert_eq!(store.control.state().unwrap().measurement, None);
        store.request_sync(store.token(), 2, Demand::User).unwrap();
        assert!(matches!(
            store.begin_sync_round(store.token(), domain(), &proof, &private, 2),
            Err(Error::RecoveryRequired)
        ));
        store.persist_sync_reconfiguration(store.token()).unwrap();
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert!(
            store
                .sync_state(store.token())
                .unwrap()
                .unwrap()
                .reconfiguration_required
        );
    }
}
