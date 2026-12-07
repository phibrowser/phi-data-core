use phi_core::{
    ids::{LocalProfileId, ProfileUuid},
    pairing::profiles::Local,
    sync::{
        profile_registration::{KeyState, select},
        profiles::Locals,
    },
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
struct Fixture {
    cases: Vec<Case>,
}
#[derive(Deserialize)]
struct Native {
    id: String,
    name: String,
}
#[derive(Deserialize)]
struct Case {
    name: String,
    locals: Vec<Native>,
    mappings: BTreeMap<String, String>,
    states: BTreeMap<String, String>,
    registry: Vec<String>,
    live: Vec<String>,
    unreadable: Vec<String>,
    creating: Vec<String>,
    view: String,
    paired: bool,
    retired: bool,
    registrations: Vec<String>,
}
fn local(s: &str) -> LocalProfileId {
    LocalProfileId::new(s.into()).unwrap()
}
fn remote(s: &str) -> ProfileUuid {
    ProfileUuid::new(s.into()).unwrap()
}
fn set(v: &[String]) -> BTreeSet<ProfileUuid> {
    v.iter().map(|s| remote(s)).collect()
}
#[test]
fn measured_registration_matches_native_admission_in_native_order() {
    let fixture: Fixture = serde_json::from_str(include_str!(
        "../../../compatibility/runtime-registration.json"
    ))
    .unwrap();
    let mut checked = 0;
    for c in fixture.cases {
        // These legacy controller modes do not supply the common Store's
        // current paired/active/drained-view admission contract.
        if !c.paired || c.retired || c.view == "absent" {
            continue;
        }
        let locals = Locals {
            assignable: c
                .locals
                .iter()
                .map(|l| Local {
                    id: local(&l.id),
                    name: l.name.clone(),
                    is_default: l.id == "Default",
                })
                .collect(),
            mappings: c
                .mappings
                .iter()
                .map(|(l, r)| (local(l), remote(r)))
                .collect(),
            pending: BTreeMap::new(),
        };
        let states = c
            .states
            .iter()
            .map(|(l, s)| {
                (
                    local(l),
                    match s.as_str() {
                        "ready" => KeyState::Ready,
                        "missing" => KeyState::Missing,
                        "unknown" => KeyState::Unknown,
                        _ => panic!("state"),
                    },
                )
            })
            .collect();
        let actual = select(
            &locals,
            &set(&c.registry),
            &set(&c.live),
            &set(&c.unreadable),
            &states,
            &c.creating.iter().map(|s| local(s)).collect(),
        )
        .unwrap();
        assert_eq!(
            actual.iter().map(|l| l.id.as_str()).collect::<Vec<_>>(),
            c.registrations,
            "{}",
            c.name
        );
        checked += 1;
    }
    assert_eq!(checked, 13);
}
#[test]
fn registration_rejects_missing_evidence_and_aliases_and_excludes_native_pending_identity() {
    let mut locals = Locals {
        assignable: vec![Local {
            id: local("A"),
            name: "a".into(),
            is_default: false,
        }],
        mappings: BTreeMap::from([(local("A"), remote("old"))]),
        pending: BTreeMap::new(),
    };
    let empty = BTreeSet::new();
    let creating = BTreeSet::new();
    assert!(select(&locals, &empty, &empty, &empty, &BTreeMap::new(), &creating).is_err());
    let states = BTreeMap::from([(local("A"), KeyState::Missing)]);
    assert_eq!(
        select(&locals, &empty, &empty, &empty, &states, &creating)
            .unwrap()
            .len(),
        1
    );
    let bogus = BTreeSet::from([remote("not-listed")]);
    assert!(select(&locals, &empty, &empty, &bogus, &states, &creating).is_err());
    locals.pending.insert(remote("new"), local("A"));
    assert!(
        select(&locals, &empty, &empty, &empty, &states, &creating)
            .unwrap()
            .is_empty()
    );
    locals
        .mappings
        .insert(local("deleted"), remote("caf\u{e9}"));
    let aliases = BTreeSet::from([remote("cafe\u{301}")]);
    assert!(select(&locals, &aliases, &empty, &empty, &states, &creating).is_err());
}

#[test]
fn runtime_registration_identity_allocation_has_independent_fixed_vectors() {
    use phi_core::ids::{
        OperationId, StoreId, generate_profile_uuid, generate_runtime_profile_key_operation,
        generate_runtime_registration_key_operation,
    };
    let store = StoreId::from_bytes([1; 16]);
    let parent = OperationId::from_bytes([2; 16]);
    let child = generate_runtime_registration_key_operation(store, parent);
    // Independently calculated with Python hashlib/uuid, not this allocator.
    assert_eq!(child.to_lowercase(), "6aff71bb-018d-8376-9a18-c7d5c01dcb26");
    assert_eq!(
        generate_profile_uuid(store, child).as_str(),
        "e880005a-b18b-8a9c-a63f-80340c484aca"
    );
    assert_ne!(child, generate_runtime_profile_key_operation(store, parent));
}
