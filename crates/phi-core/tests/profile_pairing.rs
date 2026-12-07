use phi_core::{
    ids::{LocalProfileId, ProfileUuid},
    pairing::profiles::{Choice, Decision, Error, Local, Model, Remote, RemoteChoice, Snapshot},
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

fn local_id(s: &str) -> LocalProfileId {
    LocalProfileId::new(s.into()).unwrap()
}
fn remote_id(s: &str) -> ProfileUuid {
    ProfileUuid::new(s.into()).unwrap()
}
fn model(input: &Value) -> Model {
    let snapshot = Snapshot {
        locals: input["locals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| Local {
                id: local_id(l["id"].as_str().unwrap()),
                name: l["name"].as_str().unwrap().into(),
                is_default: l["default"].as_bool().unwrap(),
            })
            .collect(),
        remotes: input["remotes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| Remote {
                id: remote_id(r["id"].as_str().unwrap()),
                name: r["name"].as_str().map(String::from),
                is_default: r["default"].as_bool(),
            })
            .collect(),
    };
    let selections = input["selections"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(id, c)| {
            let c = c.as_str().unwrap();
            (
                local_id(id),
                if c == "new" {
                    Choice::RegisterNew
                } else {
                    Choice::Remote(remote_id(c))
                },
            )
        })
        .collect();
    let choices = input["remote_choices"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(id, c)| {
            let c = c.as_str().unwrap();
            (
                remote_id(id),
                if c == "create" {
                    RemoteChoice::CreateLocal
                } else {
                    RemoteChoice::Adopt(local_id(c))
                },
            )
        })
        .collect();
    Model::new(snapshot, selections, choices).unwrap()
}
fn choice(c: &Choice) -> &str {
    match c {
        Choice::RegisterNew => "new",
        Choice::Remote(id) => id.as_str(),
    }
}
fn remote_choice(c: Option<&RemoteChoice>) -> Option<&str> {
    c.map(|c| match c {
        RemoteChoice::CreateLocal => "create",
        RemoteChoice::Adopt(id) => id.as_str(),
    })
}
fn decision(d: &Decision) -> [&str; 3] {
    match d {
        Decision::Adopt { local, remote } => ["adopt", local.as_str(), remote.as_str()],
        Decision::RegisterNew { local, name } => ["new", local.as_str(), name],
        Decision::CreateLocal { remote, name } => ["create", remote.as_str(), name],
    }
}

#[test]
fn all_native_profile_choice_schedules_match_without_rewriting_names_or_order() {
    let reference: Value =
        serde_json::from_str(include_str!("../../../compatibility/profile-pairing.json")).unwrap();
    let cases = reference["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 384);
    let mut admitted = 0;
    let mut refused = 0;
    for case in cases {
        let m = model(&case["input"]);
        let s = m.snapshot();
        let initial = Model::initial_selections(s).unwrap();
        let actual = json!({
            "initial":s.locals.iter().map(|l| choice(&initial[&l.id])).collect::<Vec<_>>(),
            "fixed":m.fixed_default().map(|r| r.id.as_str()),
            "authoritative":m.authoritative_default().map(|id|id.as_str()),
            "selections":s.locals.iter().map(|l| choice(&m.selection(l)).to_owned()).collect::<Vec<_>>(),
            "options":s.locals.iter().map(|l|m.remote_options(l).iter().map(|r|r.id.as_str()).collect::<Vec<_>>()).collect::<Vec<_>>(),
            "assignable":s.remotes.iter().map(|r|m.assignable_locals(r).iter().map(|l|l.id.as_str()).collect::<Vec<_>>()).collect::<Vec<_>>(),
            "choices":s.remotes.iter().map(|r|remote_choice(m.remote_choice(r))).collect::<Vec<_>>(),
            "unclaimed":m.unclaimed_remotes().iter().map(|r|r.id.as_str()).collect::<Vec<_>>(),
            "claimed":m.claimed_remotes().iter().map(|id|id.as_str()).collect::<Vec<_>>(),
            "create":m.create_local_remotes().iter().map(|id|id.as_str()).collect::<Vec<_>>(),
            "decisions":m.decisions().iter().map(decision).collect::<Vec<_>>(),
            "all_decided":m.all_rows_decided(),
        });
        assert_eq!(actual, case["output"], "{}", case["input"]["case"]);
        // An independent check over native output decides whether a complete
        // injective plan exists; the reference's display predicate alone cannot.
        let mut local_ids = BTreeSet::new();
        let mut remote_ids = BTreeSet::new();
        let mut valid = case["output"]["all_decided"].as_bool().unwrap();
        for d in case["output"]["decisions"].as_array().unwrap() {
            let tag = d[0].as_str().unwrap();
            let id = d[1].as_str().unwrap();
            if tag != "create" {
                valid &= local_ids.insert(id);
            }
            let remote = if tag == "adopt" {
                d[2].as_str()
            } else if tag == "create" {
                Some(id)
            } else {
                None
            };
            if let Some(remote) = remote {
                valid &= remote_ids.insert(remote)
                    && s.remotes
                        .iter()
                        .any(|r| r.id.as_str() == remote && r.name.is_some());
            }
        }
        assert_eq!(m.plan().is_ok(), valid, "plan {}", case["input"]["case"]);
        if let Ok(plan) = m.plan() {
            admitted += 1;
            plan.revalidate(s).unwrap();
            assert_eq!(plan.decisions(), m.decisions());
        } else {
            refused += 1;
        }
    }
    assert!(admitted > 40 && refused > 100);
}

fn snapshot() -> Snapshot {
    Snapshot {
        locals: vec![
            Local {
                id: local_id("Default"),
                name: "Default".into(),
                is_default: true,
            },
            Local {
                id: local_id("Work"),
                name: "Work".into(),
                is_default: false,
            },
        ],
        remotes: vec![
            Remote {
                id: remote_id("account-default"),
                name: Some("Default".into()),
                is_default: Some(true),
            },
            Remote {
                id: remote_id("account-work"),
                name: Some("Work".into()),
                is_default: Some(false),
            },
        ],
    }
}
#[test]
fn complete_plan_rechecks_all_reviewed_values_and_never_silently_adopts_a_single_candidate() {
    let mut s = snapshot();
    let m = Model::new(
        s.clone(),
        Model::initial_selections(&s).unwrap(),
        BTreeMap::new(),
    )
    .unwrap();
    let plan = m.plan().unwrap();
    for field in 0..8 {
        let mut changed = s.clone();
        match field {
            0 => changed.locals[1].name.push('!'),
            1 => changed.locals[1].id = local_id("New local"),
            2 => changed.locals[0].is_default = false,
            3 => changed.remotes[0].name = None,
            4 => changed.remotes[1].is_default = None,
            5 => changed.remotes.reverse(),
            6 => {
                changed.locals.pop();
            }
            _ => changed.remotes[0].id = remote_id("Other account default"),
        }
        assert_eq!(plan.revalidate(&changed), Err(Error::StaleReview));
    }
    s.locals = vec![s.locals[1].clone()];
    s.remotes = vec![s.remotes[1].clone()];
    let m = Model::new(s, BTreeMap::new(), BTreeMap::new()).unwrap();
    assert!(!m.all_rows_decided());
    assert_eq!(m.plan(), Err(Error::Undecided));
}

#[test]
fn presentational_choices_cannot_submit_missing_unreadable_or_duplicate_identity_claims() {
    for remote in ["missing", "unreadable", "account-default"] {
        let mut s = snapshot();
        // No authoritative default, so a second local may select any readable
        // candidate. This deliberately supplies states a native picker hides.
        s.locals[0].is_default = false;
        s.remotes[1].name = None;
        s.remotes[1].id = remote_id("unreadable");
        let picks = BTreeMap::from([
            (
                s.locals[0].id.clone(),
                Choice::Remote(remote_id("account-default")),
            ),
            (s.locals[1].id.clone(), Choice::Remote(remote_id(remote))),
        ]);
        let m = Model::new(s, picks, BTreeMap::new()).unwrap();
        assert!(m.all_rows_decided());
        assert_eq!(
            m.plan(),
            Err(if remote == "account-default" {
                Error::DuplicateClaim
            } else {
                Error::InvalidSelection
            })
        );
    }
}

#[test]
fn identity_collisions_and_duplicate_local_defaults_are_refused_without_normalizing_ids() {
    for mutation in 0..5 {
        let mut s = snapshot();
        match mutation {
            0 => s.locals.push(s.locals[1].clone()),
            1 => s.remotes.push(s.remotes[1].clone()),
            2 => s.locals[1].is_default = true,
            3 => {
                s.locals[0].id = local_id("Café");
                s.locals[1].id = local_id("Cafe\u{301}");
            }
            _ => {
                s.remotes[0].id = remote_id("Café");
                s.remotes[1].id = remote_id("Cafe\u{301}");
            }
        }
        assert_eq!(
            Model::new(s, BTreeMap::new(), BTreeMap::new()).err(),
            Some(if mutation >= 3 {
                Error::AmbiguousIdentity
            } else {
                Error::InvalidSnapshot
            })
        );
    }
    let mut s = snapshot();
    s.remotes[1].id = remote_id("Café");
    let picks = BTreeMap::from([(
        s.locals[1].id.clone(),
        Choice::Remote(remote_id("Cafe\u{301}")),
    )]);
    assert_eq!(
        Model::new(s, picks, BTreeMap::new()).err(),
        Some(Error::AmbiguousIdentity)
    );
}

#[test]
fn exact_review_bytes_are_retained_even_when_names_are_canonically_equal() {
    let mut s = snapshot();
    s.locals[1].name = "Café".into();
    s.remotes[1].name = Some("Cafe\u{301}".into());
    let m = Model::new(
        s.clone(),
        Model::initial_selections(&s).unwrap(),
        BTreeMap::new(),
    )
    .unwrap();
    let plan = m.plan().unwrap();
    assert_eq!(m.snapshot(), &s);
    s.remotes[1].name = Some("Café".into());
    assert_eq!(plan.revalidate(&s), Err(Error::StaleReview));
}

#[test]
fn oversized_snapshot_or_stale_selection_is_refused_before_canonical_identity_processing() {
    let mut s = snapshot();
    s.locals[0].name = "x".repeat(phi_core::wire::MAX_MESSAGE_BYTES);
    assert_eq!(Model::initial_selections(&s), Err(Error::TooLarge));
    assert_eq!(
        Model::new(s, BTreeMap::new(), BTreeMap::new()).err(),
        Some(Error::TooLarge)
    );
    let choices = BTreeMap::from([(
        local_id("stale"),
        Choice::Remote(remote_id(&"x".repeat(phi_core::wire::MAX_MESSAGE_BYTES))),
    )]);
    assert_eq!(
        Model::new(snapshot(), choices, BTreeMap::new()).err(),
        Some(Error::TooLarge)
    );
}
