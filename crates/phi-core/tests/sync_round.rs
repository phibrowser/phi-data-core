use phi_core::{
    sync::round::{Error, Gate, PAGE_BUDGET, Phase, Round},
    wire::updates,
};

fn round() -> Round {
    Round::new(Gate::Open, b"old".to_vec(), "birthday".into()).unwrap()
}
fn response(marker: &[u8], more: bool, birthday: &str) -> Vec<u8> {
    // Tiny independent protobuf frame with no entities. Empty pages can still
    // have changes_remaining > 0 and cannot authorize publication.
    let marker = [vec![8, 0xd0, 0x0f, 18, marker.len() as u8], marker.to_vec()].concat();
    let updates = [vec![32, u8::from(more), 42, marker.len() as u8], marker].concat();
    [
        vec![18, updates.len() as u8],
        updates,
        vec![50, birthday.len() as u8],
        birthday.as_bytes().to_vec(),
    ]
    .concat()
}

#[test]
fn every_admission_gate_is_enforced_and_new_rounds_always_pull() {
    for gate in [
        Gate::LocalOnly,
        Gate::Locked,
        Gate::AwaitingProfiles,
        Gate::MappingPaused,
        Gate::ReconfigurationRequired,
        Gate::Retiring,
    ] {
        assert_eq!(
            Round::new(gate, vec![], String::new()).unwrap_err(),
            Error::Admission(gate)
        );
    }
    let mut r = round();
    assert_eq!(r.phase(), Phase::PullReady);
    assert_eq!(
        r.request_pull().unwrap().body(),
        updates::request(b"old", "birthday").unwrap()
    );
}

#[test]
fn final_page_parsing_never_publishes_until_the_atomic_store_commit_succeeds() {
    for storage_ok in [false, true] {
        let mut r = round();
        let request = r.request_pull().unwrap();
        assert_eq!(r.phase(), Phase::PullInFlight);
        assert_eq!(r.request_pull().unwrap_err(), Error::WrongPhase);
        let page = r
            .receive(&request, &response(b"new", false, "birthday"))
            .unwrap();
        assert_eq!(r.phase(), Phase::PageAwaitingCommit);
        assert_eq!(r.committed_marker(), b"old");
        assert_eq!(page.page().marker, b"new");
        assert_eq!(r.request_pull().unwrap_err(), Error::WrongPhase);
        if storage_ok {
            r.page_committed(&page).unwrap();
            assert_eq!(r.phase(), Phase::PublicationAllowed);
            assert_eq!(r.committed_marker(), b"new");
        } else {
            r.page_failed(&page).unwrap();
            assert_eq!(r.phase(), Phase::Failed);
            assert_eq!(r.committed_marker(), b"old");
        }
        assert_eq!(r.page_committed(&page), Err(Error::StaleCompletion));
        assert_eq!(
            r.receive(&request, &response(b"new", false, "birthday"))
                .unwrap_err(),
            Error::StaleCompletion
        );
    }
}

#[test]
fn mapping_pause_drains_admitted_round_but_security_revokes_at_every_boundary() {
    for gate in [
        Gate::MappingPaused,
        Gate::LocalOnly,
        Gate::Locked,
        Gate::AwaitingProfiles,
        Gate::ReconfigurationRequired,
        Gate::Retiring,
    ] {
        for boundary in 0..3 {
            let mut r = round();
            if boundary == 0 {
                r.gate_changed(gate);
            }
            if gate != Gate::MappingPaused && boundary == 0 {
                assert_eq!(r.request_pull().unwrap_err(), Error::WrongPhase);
                continue;
            }
            let request = r.request_pull().unwrap();
            if boundary == 1 {
                r.gate_changed(gate);
            }
            if gate != Gate::MappingPaused && boundary == 1 {
                assert_eq!(
                    r.receive(&request, &response(b"new", false, "birthday"))
                        .unwrap_err(),
                    Error::StaleCompletion
                );
                continue;
            }
            let page = r
                .receive(&request, &response(b"new", false, "birthday"))
                .unwrap();
            if boundary == 2 {
                r.gate_changed(gate);
            }
            if gate == Gate::MappingPaused {
                r.page_committed(&page).unwrap();
                assert_eq!(r.phase(), Phase::PublicationAllowed);
            } else {
                assert_eq!(r.page_committed(&page), Err(Error::StaleCompletion));
                assert_eq!(r.committed_marker(), b"old");
            }
            r.gate_changed(Gate::Locked);
            r.gate_changed(Gate::Open);
            assert_eq!(r.phase(), Phase::Retired);
        }
    }
}

#[test]
fn empty_pages_and_budget_exhaustion_do_not_mean_drained() {
    for final_more in [true, false] {
        let mut r = round();
        for i in 0..PAGE_BUDGET {
            let request = r.request_pull().unwrap();
            let more = i < PAGE_BUDGET - 1 || final_more;
            let page = r
                .receive(&request, &response(&[i as u8], more, "birthday"))
                .unwrap();
            assert!(page.page().entries.is_empty());
            r.page_committed(&page).unwrap();
        }
        assert_eq!(
            r.phase(),
            if final_more {
                Phase::BudgetExhausted
            } else {
                Phase::PublicationAllowed
            }
        );
        if !final_more {
            r.require_pull().unwrap();
        }
        assert_eq!(r.phase(), Phase::BudgetExhausted);
        assert_eq!(r.request_pull().unwrap_err(), Error::WrongPhase);
        let restarted = Round::new(
            Gate::Open,
            r.committed_marker().to_vec(),
            r.committed_birthday().into(),
        )
        .unwrap();
        assert_eq!(restarted.phase(), Phase::PullReady);
    }
}

#[test]
fn old_round_and_old_page_completions_cannot_mutate_a_new_round() {
    let mut old = round();
    let old_request = old.request_pull().unwrap();
    let old_page = old
        .receive(&old_request, &response(b"old-page", false, "birthday"))
        .unwrap();
    let mut r = round();
    let request = r.request_pull().unwrap();
    assert_eq!(
        r.receive(&old_request, &response(b"stale", false, "birthday"))
            .unwrap_err(),
        Error::StaleCompletion
    );
    assert_eq!(
        r.transport_failed(&old_request),
        Err(Error::StaleCompletion)
    );
    let page = r
        .receive(&request, &response(b"next", true, "birthday"))
        .unwrap();
    assert_eq!(r.page_committed(&old_page), Err(Error::StaleCompletion));
    r.page_committed(&page).unwrap();
    let next = r.request_pull().unwrap();
    assert_eq!(
        r.receive(&request, &response(b"stale", false, "birthday"))
            .unwrap_err(),
        Error::StaleCompletion
    );
    assert_eq!(r.page_failed(&page), Err(Error::StaleCompletion));
    r.transport_failed(&next).unwrap();
    assert_eq!(r.phase(), Phase::Failed);
    assert_eq!(r.committed_marker(), b"next");
}

#[test]
fn missing_baseline_replay_rewinds_marker_without_resetting_the_page_budget() {
    for pages in [1, PAGE_BUDGET] {
        let mut r = round();
        for i in 0..pages {
            let request = r.request_pull().unwrap();
            let page = r
                .receive(&request, &response(b"delta", i + 1 < pages, "birthday"))
                .unwrap();
            r.page_committed(&page).unwrap();
        }
        r.replay_armed().unwrap();
        assert_eq!(r.committed_marker(), b"");
        assert_eq!(r.committed_birthday(), "birthday");
        if pages == PAGE_BUDGET {
            assert_eq!(r.phase(), Phase::BudgetExhausted);
            assert_eq!(r.request_pull().unwrap_err(), Error::WrongPhase);
        } else {
            assert_eq!(
                r.request_pull().unwrap().body(),
                updates::request(b"", "birthday").unwrap()
            );
        }
    }
}

#[test]
fn birthday_is_pinned_only_after_commit_and_mismatch_or_parse_failure_stops_round() {
    let mut r = Round::new(Gate::Open, vec![], String::new()).unwrap();
    let request = r.request_pull().unwrap();
    let page = r
        .receive(&request, &response(b"next", true, "birthday"))
        .unwrap();
    assert_eq!(r.committed_birthday(), "");
    r.page_committed(&page).unwrap();
    assert_eq!(r.committed_birthday(), "birthday");
    let request = r.request_pull().unwrap();
    assert_eq!(
        r.receive(&request, &response(b"bad", false, "changed"))
            .unwrap_err(),
        Error::Protocol(updates::Error::ReconfigurationRequired)
    );
    assert_eq!(r.phase(), Phase::Failed);
    assert_eq!(r.committed_marker(), b"next");
    for bytes in [vec![], vec![18, 100], vec![32, 2]] {
        let mut r = round();
        let request = r.request_pull().unwrap();
        assert!(r.receive(&request, &bytes).is_err());
        assert_eq!(r.phase(), Phase::Failed);
        assert_eq!(r.committed_marker(), b"old");
    }
}

#[test]
fn conflict_repull_withdraws_publication_until_the_new_pull_is_committed() {
    let mut r = round();
    let request = r.request_pull().unwrap();
    let page = r
        .receive(&request, &response(b"first", false, "birthday"))
        .unwrap();
    r.page_committed(&page).unwrap();
    r.require_pull().unwrap();
    assert_eq!(r.phase(), Phase::PullReady);
    let request = r.request_pull().unwrap();
    let page = r
        .receive(&request, &response(b"second", false, "birthday"))
        .unwrap();
    assert_eq!(r.phase(), Phase::PageAwaitingCommit);
    r.page_failed(&page).unwrap();
    assert_eq!(r.phase(), Phase::Failed);
    r.gate_changed(Gate::Open);
    assert_eq!(r.phase(), Phase::Failed);
    r.finish();
    assert_eq!(r.phase(), Phase::Retired);
}
