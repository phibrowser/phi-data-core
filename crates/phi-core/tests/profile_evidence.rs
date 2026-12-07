use phi_core::{
    ids::LocalProfileId,
    sync::{
        profile_evidence::{Evidence, Failure, Failures},
        profile_pause::{Category, PassResult},
    },
};
use serde_json::Value;
use std::collections::BTreeSet;
fn fixture() -> Value {
    serde_json::from_str(include_str!("../../../compatibility/profile-evidence.json")).unwrap()
}
fn ids(v: &Value) -> Vec<LocalProfileId> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| LocalProfileId::new(s.as_str().unwrap().into()).unwrap())
        .collect()
}
fn result(v: &Value) -> PassResult {
    match v.as_str().unwrap() {
        "measured" => PassResult::Measured,
        "heldTransient" => PassResult::Transient,
        "definitiveFailure" => PassResult::Definitive,
        other => panic!("{other}"),
    }
}
fn category(v: &Value) -> Category {
    match v.as_str().unwrap() {
        "offline" => Category::Offline,
        "signInExpired" => Category::SignInExpired,
        "serverError" => Category::ServerError,
        "other" => Category::Other,
        other => panic!("{other}"),
    }
}
#[test]
fn every_native_missing_evidence_trace_matches_without_erasing_held_observations() {
    let f = fixture();
    for row in f["traces"].as_array().unwrap() {
        let mut evidence = Evidence::default();
        evidence
            .observe(
                &[],
                false,
                &ids(&row["initial"]).into_iter().collect(),
                &BTreeSet::new(),
            )
            .unwrap();
        for (step, expected) in row["steps"]
            .as_array()
            .unwrap()
            .iter()
            .zip(row["observations"].as_array().unwrap())
        {
            evidence
                .observe(
                    &ids(&step["locals"]),
                    step["enumerated"].as_bool().unwrap(),
                    &ids(&step["absent"]).into_iter().collect(),
                    &ids(&step["resolved"]).into_iter().collect(),
                )
                .unwrap();
            assert_eq!(
                evidence.known(),
                &ids(expected).into_iter().collect(),
                "{}",
                row["name"]
            );
        }
    }
}
#[test]
fn every_native_failure_and_result_precedence_case_matches() {
    let f = fixture();
    for row in f["failures"].as_array().unwrap() {
        let failure = match row["kind"].as_str().unwrap() {
            "http" => Failure::Http(row["status"].as_u64().unwrap().try_into().unwrap()),
            "offline" | "timeout" | "lost" | "findHost" | "connectHost" | "dns" | "roaming"
            | "dataDenied" => Failure::Offline,
            "signIn" => Failure::SignInExpired,
            "locked" => Failure::Locked,
            "mapped" => Failure::MappingChanged,
            "contention" => Failure::Contended,
            "decode" | "badEnvelope" | "crypto" | "cryptoKit" | "decoding" => Failure::Malformed,
            "defaultMismatch" => Failure::DefaultMismatch,
            "lastActive" => Failure::LastActiveDevice,
            "cancelled" | "transportOther" | "other" => Failure::Unavailable,
            other => panic!("{other}"),
        };
        assert_eq!(
            failure.classification(),
            (result(&row["result"]), category(&row["category"])),
            "{row}"
        );
    }
    for row in f["combinations"].as_array().unwrap() {
        for reverse in [false, true] {
            let mut values = row["values"].as_array().unwrap().clone();
            if reverse {
                values.reverse()
            }
            let mut failures = Failures::default();
            let mut grouped = Failures::default();
            for value in values {
                let mut child = Failures::default();
                match result(&value) {
                    PassResult::Measured => {}
                    PassResult::Transient => {
                        failures.note(Failure::Unavailable);
                        child.note(Failure::Unavailable);
                    }
                    PassResult::Definitive => {
                        failures.note(Failure::Malformed);
                        child.note(Failure::Malformed);
                    }
                }
                grouped.merge(&child);
            }
            assert_eq!(failures.result(), result(&row["result"]));
            assert_eq!(grouped.result(), result(&row["result"]));
        }
    }
}
#[test]
fn invalid_identity_evidence_cannot_partially_prune_prior_observations() {
    let work = LocalProfileId::new("Work".into()).unwrap();
    let mut e = Evidence::default();
    e.observe(&[], false, &[work].into_iter().collect(), &BTreeSet::new())
        .unwrap();
    let before = e.clone();
    for names in [["e\u{301}", "é"], ["Work", "Work"]] {
        let locals: Vec<_> = names
            .into_iter()
            .map(|s| LocalProfileId::new(s.into()).unwrap())
            .collect();
        assert!(
            e.observe(&locals, true, &BTreeSet::new(), &BTreeSet::new())
                .is_err()
        );
        assert_eq!(e, before);
    }
    let mut failures = Failures::default();
    failures.note(Failure::Offline);
    failures.note(Failure::Malformed);
    assert_eq!(failures.result(), PassResult::Definitive);
    assert_eq!(failures.category(), Some(Category::Offline));
    let mut earlier = Failures::default();
    earlier.note(Failure::Http(503));
    earlier.merge(&failures);
    assert_eq!(earlier.result(), PassResult::Definitive);
    assert_eq!(earlier.category(), Some(Category::ServerError));
}

#[test]
fn incremental_lookup_evidence_requires_current_enumeration_and_an_exact_member() {
    let locals: Vec<_> = (0..20_000)
        .map(|i| LocalProfileId::new(format!("Profile-{i}")).unwrap())
        .collect();
    let mut e = Evidence::default();
    let old = e.enumerate(&locals).unwrap();
    for id in &locals {
        e.lookup(&old, id, false).unwrap();
    }
    assert_eq!(e.known().len(), locals.len());
    let current = e.enumerate(&locals[..1]).unwrap();
    assert_eq!(e.known().len(), 1);
    assert!(e.lookup(&old, &locals[1], false).is_err());
    assert!(e.lookup(&current, &locals[1], false).is_err());
    assert_eq!(e.known().len(), 1);
    e.lookup(&current, &locals[0], true).unwrap();
    assert!(e.known().is_empty());
}
