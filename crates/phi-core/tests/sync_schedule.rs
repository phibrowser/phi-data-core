use phi_core::sync::schedule::{Completion as C, Demand as D, Error, Scheduler, Wake};

#[test]
fn polling_tracks_stream_health_and_ready_requests_a_coalesced_catchup() {
    let mut s = Scheduler::default();
    s.start(0).unwrap();
    assert_eq!(s.complete(10, C::Drained).unwrap(), Wake::At(60_000));
    assert_eq!(s.health(100, true).unwrap(), Wake::At(350));
    s.start(350).unwrap();
    assert_eq!(s.complete(400, C::Drained).unwrap(), Wake::At(300_100));
    assert_eq!(s.health(500, false).unwrap(), Wake::At(60_500));
    assert_eq!(s.health(600, false).unwrap(), Wake::At(60_500));
    assert_eq!(s.start(60_499), Err(Error::TooEarly(60_500)));
    assert_eq!(s.start(60_500), Err(Error::TooEarly(60_750)));
    s.start(60_750).unwrap();
}

#[test]
fn hints_use_a_fixed_window_and_hints_during_a_round_wait_for_its_completion() {
    let mut s = Scheduler::default();
    s.start(0).unwrap();
    s.complete(0, C::Drained).unwrap();
    assert_eq!(s.demand(10, D::Invalidation).unwrap(), Wake::At(260));
    assert_eq!(s.demand(250, D::LocalEdit).unwrap(), Wake::At(260));
    assert_eq!(s.start(259), Err(Error::TooEarly(260)));
    s.start(260).unwrap();
    assert_eq!(
        s.demand(270, D::Invalidation).unwrap(),
        Wake::Running { poll_at: 60_000 }
    );
    assert_eq!(
        s.demand(900, D::LocalEdit).unwrap(),
        Wake::Running { poll_at: 60_000 }
    );
    assert_eq!(s.complete(1000, C::Drained).unwrap(), Wake::At(1250));
    assert_eq!(s.demand(1100, D::Invalidation).unwrap(), Wake::At(1250));
    s.start(1250).unwrap();
    s.demand(1300, D::User).unwrap();
    assert_eq!(s.complete(1400, C::Drained).unwrap(), Wake::At(1400));
}

#[test]
fn exactly_four_budget_followups_are_allowed_until_a_round_really_drains() {
    let mut s = Scheduler::default();
    for n in 0..5 {
        s.start(n).unwrap();
        assert_eq!(
            s.complete(n, C::PageBudget).unwrap(),
            Wake::At(if n < 4 { n } else { 60_000 })
        );
    }
    // A user may request work, but cannot reset the automatic continuation cap.
    s.demand(5, D::User).unwrap();
    s.start(5).unwrap();
    assert_eq!(s.complete(5, C::PageBudget).unwrap(), Wake::At(60_000));
    assert_eq!(s.wake(60_000).unwrap(), Wake::At(60_250));
    s.start(60_250).unwrap();
    assert_eq!(s.complete(60_251, C::Drained).unwrap(), Wake::At(120_000));
    s.demand(60_252, D::User).unwrap();
    s.start(60_252).unwrap();
    assert_eq!(s.complete(60_253, C::PageBudget).unwrap(), Wake::At(60_253));
}

#[test]
fn failures_do_not_recurse_and_demand_does_not_override_transport_deferral() {
    let mut s = Scheduler::default();
    s.start(0).unwrap();
    assert_eq!(s.complete(1, C::Failed).unwrap(), Wake::At(60_000));
    assert_eq!(s.complete(2, C::PageBudget), Err(Error::NotRunning));
    s.demand(3, D::User).unwrap();
    s.start(3).unwrap();
    s.defer(4, 120_000).unwrap();
    assert_eq!(s.complete(5, C::PageBudget).unwrap(), Wake::At(120_004));
    assert_eq!(s.demand(6, D::User).unwrap(), Wake::At(120_004));
    assert_eq!(s.health(7, true).unwrap(), Wake::At(120_004));
    assert_eq!(s.defer(8, 1).unwrap(), Wake::At(120_004));
    assert_eq!(s.start(120_003), Err(Error::TooEarly(120_004)));
    s.start(120_004).unwrap();
}

#[test]
fn a_regressed_clock_cannot_consume_the_round_or_shorten_a_deadline() {
    let mut s = Scheduler::default();
    s.start(100).unwrap();
    assert_eq!(s.complete(99, C::Drained), Err(Error::TimeRegressed));
    assert!(s.running());
    assert_eq!(s.demand(90, D::User), Err(Error::TimeRegressed));
    assert_eq!(s.complete(101, C::Failed).unwrap(), Wake::At(60_100));
    assert_eq!(s.health(100, true), Err(Error::TimeRegressed));
    assert_eq!(s.wake(102).unwrap(), Wake::At(60_100));
    assert_eq!(s.wake(u64::MAX), Err(Error::TimeExhausted));
    assert_eq!(s.wake(103).unwrap(), Wake::At(60_100));
}

#[test]
fn local_rounds_do_not_postpone_periodic_polling_and_expiry_during_a_round_is_retained() {
    let mut s = Scheduler::default();
    s.start(0).unwrap();
    s.complete(1, C::Drained).unwrap();
    for now in [10_000, 20_000, 30_000, 40_000] {
        s.demand(now, D::User).unwrap();
        s.start(now).unwrap();
        assert_eq!(s.complete(now + 1, C::Drained).unwrap(), Wake::At(60_000));
    }
    s.demand(50_000, D::User).unwrap();
    s.start(50_000).unwrap();
    assert_eq!(s.wake(60_000).unwrap(), Wake::Running { poll_at: 120_000 });
    assert_eq!(s.complete(70_000, C::Drained).unwrap(), Wake::At(70_250));
    s.start(70_250).unwrap();
    assert_eq!(s.complete(70_251, C::Drained).unwrap(), Wake::At(120_000));
}
