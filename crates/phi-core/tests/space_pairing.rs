use phi_core::{
    commands::SpaceRef,
    ids::{
        LocalProfileId, LocalSpaceId, OperationId, ProfileUuid, SpaceUuid, StoreId, StoreRevision,
        generate_pin_lineage, generate_space_uuid,
    },
    numeric::RawNumber,
    pairing::spaces::{self, *},
    timestamp::LocalTimestamp,
};
use serde_json::{Value as Json, json};
use std::collections::{BTreeMap, BTreeSet};

fn local(s: &str) -> SpaceRef {
    if s == "default-space" {
        SpaceRef::Default
    } else {
        SpaceRef::Space(LocalSpaceId::new(s.into()).unwrap())
    }
}
fn name(id: &SpaceRef) -> &str {
    match id {
        SpaceRef::Default => "default-space",
        SpaceRef::Space(id) => id.as_str(),
    }
}
fn sid(s: &str) -> SpaceUuid {
    SpaceUuid::new(s.into()).unwrap()
}
fn lid(s: &str) -> LocalSpaceId {
    LocalSpaceId::new(s.into()).unwrap()
}
fn pid(s: &str) -> LocalProfileId {
    LocalProfileId::new(s.into()).unwrap()
}
fn gid(s: &str) -> ProfileUuid {
    ProfileUuid::new(s.into()).unwrap()
}
fn number(v: &Json) -> Option<RawNumber> {
    v.as_f64().map(|v| RawNumber::Binary64(v.to_bits()))
}
fn assignment(a: &Assignment) -> &str {
    match a {
        Assignment::AddAsNew => "new",
        Assignment::Existing(id) => id.as_str(),
    }
}
fn input(v: &Json) -> Snapshot {
    Snapshot {
        locals: v["locals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| Local {
                id: local(l["id"].as_str().unwrap()),
                profile: pid(l["profile"].as_str().unwrap()),
                name: l["name"].as_str().unwrap().into(),
                color: l["color"].as_str().unwrap().into(),
                icon: l["icon"].as_str().unwrap().into(),
                sort_order: l["rank"].as_i64().unwrap(),
                created: LocalTimestamp::from_unix_milliseconds(
                    (l["created"].as_f64().unwrap() * 1000.0) as i64,
                ),
                theme: l["theme"].as_str().map(String::from),
                light: number(&l["light"]),
                dark: number(&l["dark"]),
            })
            .collect(),
        remotes: v["remotes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| Remote {
                id: sid(r["id"].as_str().unwrap()),
                profile: gid(r["profile"].as_str().unwrap()),
                is_default: r["default"].as_bool().unwrap(),
                name: r["name"].as_str().unwrap().into(),
                color: r["color"].as_str().unwrap().into(),
                icon: r["icon"].as_str().unwrap().into(),
                theme: r["theme"].as_str().unwrap().into(),
                light: r["light"].as_i64().unwrap(),
                dark: r["dark"].as_i64().unwrap(),
            })
            .collect(),
        local_profile_names: BTreeMap::new(),
        remote_profile_names: BTreeMap::new(),
        skipped_entities: 0,
    }
}
fn choices(v: &Json) -> BTreeMap<SpaceRef, Assignment> {
    v.as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| {
            (
                local(k),
                if v == "new" {
                    Assignment::AddAsNew
                } else {
                    Assignment::Existing(sid(v.as_str().unwrap()))
                },
            )
        })
        .collect()
}
fn choices_json(v: &BTreeMap<SpaceRef, Assignment>) -> Json {
    json!(
        v.iter()
            .map(|(k, v)| (name(k), assignment(v)))
            .collect::<BTreeMap<_, _>>()
    )
}
fn value(v: &spaces::Value) -> Json {
    match v {
        spaces::Value::Default => json!({"kind":"default"}),
        spaces::Value::Text(v) => json!({"kind":"text","value":v}),
        spaces::Value::Icon(v) => json!({"kind":"icon","value":v}),
        spaces::Value::Percent(v) => json!({"kind":"percent","value":v}),
    }
}
fn field(f: Field) -> &'static str {
    match f {
        Field::Name => "name",
        Field::Icon => "icon",
        Field::Color => "color",
        Field::Theme => "theme",
        Field::OpacityLight => "opacityLight",
        Field::OpacityDark => "opacityDark",
    }
}
fn diffs_json(d: &[Overwrite]) -> Json {
    json!(d.iter().map(|d|json!({"id":name(&d.local),"name":d.name,"icon":d.icon,
        "changes":d.changes.iter().map(|c|json!({"field":field(c.field),"local":value(&c.local),"account":value(&c.account)})).collect::<Vec<_>>()
    })).collect::<Vec<_>>())
}
#[test]
fn every_native_choice_and_six_field_overwrite_schedule_matches() {
    let reference: Json =
        serde_json::from_str(include_str!("../../../compatibility/space-pairing.json")).unwrap();
    assert_eq!(reference["cases"].as_array().unwrap().len(), 448);
    for case in reference["cases"].as_array().unwrap() {
        let i = &case["input"];
        let m = Model::new(input(i), choices(&i["selections"])).unwrap();
        let mappings = i["profile_mappings"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (pid(k), gid(v.as_str().unwrap())))
            .collect();
        let explicit = i["explicit"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| local(v.as_str().unwrap()))
            .collect();
        let actual = json!({
            "rows":m.rows().iter().map(|l|name(&l.id)).collect::<Vec<_>>(),
            "default":m.default_row().map(|l|name(&l.id)),
            "assignments":m.rows().iter().map(|l|m.assignment(l).map(assignment)).collect::<Vec<_>>(),
            "options":m.rows().iter().map(|l|m.assignable_remotes(l).iter().map(|r|r.id.as_str()).collect::<Vec<_>>()).collect::<Vec<_>>(),
            "unassigned":m.unassigned_remotes().iter().map(|r|r.id.as_str()).collect::<Vec<_>>(),
            "all_decided":m.all_rows_decided(),
            "decisions":m.decisions().iter().map(|d|[name(&d.local),assignment(&d.assignment)]).collect::<Vec<_>>(),
            "add_all":choices_json(&m.add_all_as_new()),
            "suggested":choices_json(&m.suggesting_same_names(&mappings,&explicit).unwrap()),
            "diffs":diffs_json(&m.overwrite_diffs(|s|(s=="night").then(||"Night".into())).unwrap()),
        });
        assert_eq!(actual, case["output"], "{}", i["case"]);
        assert_eq!(
            m.plan().is_ok(),
            case["output"]["all_decided"].as_bool().unwrap()
        );
        if let Ok(plan) = m.plan() {
            plan.revalidate(m.snapshot()).unwrap();
            assert_eq!(plan.decisions().len(), m.rows().len());
            let targets: Vec<_> = plan
                .decisions()
                .iter()
                .filter_map(|d| match &d.assignment {
                    Assignment::Existing(id) => Some(id),
                    _ => None,
                })
                .collect();
            assert_eq!(targets.len(), targets.iter().collect::<BTreeSet<_>>().len());
        }
        if let Some(mask) = i["case"].as_str().unwrap().strip_prefix("diff:") {
            let n = mask.parse::<u32>().unwrap().count_ones() as usize;
            assert_eq!(
                m.overwrite_diffs(|_| None)
                    .unwrap()
                    .iter()
                    .map(|d| d.changes.len())
                    .sum::<usize>(),
                n
            );
        }
    }
}
fn snapshot() -> Snapshot {
    let l = Local {
        id: local("L1"),
        profile: pid("P1"),
        name: "Work".into(),
        color: "#111".into(),
        icon: "work".into(),
        sort_order: 2,
        created: LocalTimestamp::from_unix_milliseconds(123250),
        theme: None,
        light: None,
        dark: Some(RawNumber::Binary64(0.8505f64.to_bits())),
    };
    let r = Remote {
        id: sid("R1"),
        profile: gid("G1"),
        is_default: false,
        name: l.name.clone(),
        color: l.color.clone(),
        icon: l.icon.clone(),
        theme: "".into(),
        light: -2,
        dark: 851,
    };
    Snapshot {
        locals: vec![l],
        remotes: vec![r],
        local_profile_names: BTreeMap::new(),
        remote_profile_names: BTreeMap::new(),
        skipped_entities: 0,
    }
}
fn plan(s: Snapshot, a: Assignment) -> spaces::Plan {
    let id = s.locals[0].id.clone();
    Model::new(s, BTreeMap::from([(id, a)]))
        .unwrap()
        .plan()
        .unwrap()
}
#[test]
fn all_review_fields_and_incomplete_preview_counts_are_revalidated() {
    let original = snapshot();
    let p = plan(original.clone(), Assignment::Existing(sid("R1")));
    for f in 0..23 {
        let mut s = original.clone();
        match f {
            0 => s.locals[0].name.push('!'),
            1 => s.locals[0].icon.push('!'),
            2 => s.locals[0].color.push('!'),
            3 => s.locals[0].sort_order += 1,
            4 => s.locals[0].profile = pid("P2"),
            5 => s.locals[0].created = LocalTimestamp::from_unix_milliseconds(1),
            6 => s.locals[0].theme = Some("".into()),
            7 => s.locals[0].light = Some(RawNumber::Binary64((-0.0f64).to_bits())),
            8 => s.locals[0].dark = Some(RawNumber::Integer(1)),
            9 => s.locals[0].id = local("L2"),
            10 => s.remotes[0].id = sid("R2"),
            11 => s.remotes[0].profile = gid("G2"),
            12 => s.remotes[0].name.push('!'),
            13 => s.remotes[0].icon.push('!'),
            14 => s.remotes[0].color.push('!'),
            15 => s.remotes[0].theme = "default".into(),
            16 => s.remotes[0].light = -3,
            17 => s.remotes[0].dark += 1,
            18 => s.skipped_entities = 1,
            19 => {
                s.local_profile_names.insert(pid("P1"), "Local".into());
            }
            20 => {
                s.remote_profile_names.insert(gid("G1"), "Remote".into());
            }
            21 => s.locals.clear(),
            _ => s.remotes.clear(),
        }
        assert_eq!(p.revalidate(&s), Err(Error::StaleReview), "field {f}");
    }
}
#[test]
fn rank_owner_and_date_are_review_evidence_but_never_extra_overwrite_fields() {
    let mut s = snapshot();
    s.locals[0].sort_order = i64::MAX;
    s.locals[0].profile = pid("different");
    s.locals[0].created = LocalTimestamp::from_unix_milliseconds(i64::MIN);
    let p = plan(s, Assignment::Existing(sid("R1")));
    assert!(p.overwrite_diffs(|_| None).unwrap().is_empty());
}
#[test]
fn invalid_numbers_reserved_roles_and_ambiguous_ids_refuse_without_coercion() {
    for bad in [
        RawNumber::Binary64(f64::NAN.to_bits()),
        RawNumber::Binary64(f64::INFINITY.to_bits()),
        RawNumber::Binary64(f64::MAX.to_bits()),
        RawNumber::Integer(i64::MAX),
    ] {
        let mut s = snapshot();
        s.locals[0].light = Some(bad);
        assert_eq!(
            Model::new(s, BTreeMap::new()).err(),
            Some(Error::InvalidOpacity)
        );
    }
    for f in 0..8 {
        let mut s = snapshot();
        match f {
            0 => s.locals[0].id = SpaceRef::Space(lid("default-space")),
            1 => s.locals[0].id = local("space.incognito.123"),
            2 => s.remotes[0].is_default = true,
            3 => s.remotes[0].id = sid("default-space"),
            4 => s.remotes[0].id = sid("incognito-space"),
            5 => s.locals.push(s.locals[0].clone()),
            6 => s.remotes.push(s.remotes[0].clone()),
            _ => {
                s.locals[0].id = local("Café");
                let mut duplicate = s.locals[0].clone();
                duplicate.id = local("Cafe\u{301}");
                s.locals.push(duplicate);
            }
        }
        assert_eq!(
            Model::new(s, BTreeMap::new()).err(),
            Some(if f < 5 {
                Error::ReservedIdentity
            } else if f < 7 {
                Error::InvalidSnapshot
            } else {
                Error::AmbiguousIdentity
            })
        );
    }
}

#[test]
fn reserved_prefix_cases_match_the_native_witness_and_raw_zero_changes_need_review() {
    for (id, reserved) in [
        ("space.incognito", true),
        ("space.incognito.123", true),
        ("space.incognitoX", true),
        ("SPACE.INCOGNITO", false),
        (" space.incognito", false),
    ] {
        let mut s = snapshot();
        s.locals[0].id = local(id);
        assert_eq!(
            Model::new(s, BTreeMap::new()).err(),
            reserved.then_some(Error::ReservedIdentity)
        );
    }
    let mut s = snapshot();
    s.locals[0].light = Some(RawNumber::Binary64(0.0f64.to_bits()));
    s.remotes[0].light = 0;
    let p = plan(s.clone(), Assignment::Existing(sid("R1")));
    assert!(p.overwrite_diffs(|_| None).unwrap().is_empty());
    s.locals[0].light = Some(RawNumber::Binary64((-0.0f64).to_bits()));
    assert_eq!(p.revalidate(&s), Err(Error::StaleReview));
    let p = plan(s, Assignment::Existing(sid("R1")));
    assert!(p.overwrite_diffs(|_| None).unwrap().is_empty());
}
#[test]
fn suggestions_preserve_explicit_choices_and_reject_ambiguous_profile_inputs() {
    let s = snapshot();
    let m = Model::new(s, BTreeMap::new()).unwrap();
    let profiles = BTreeMap::from([(pid("P1"), gid("G1"))]);
    assert!(
        m.suggesting_same_names(&profiles, &BTreeSet::from([local("L1")]))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        m.suggesting_same_names(&profiles, &BTreeSet::new())
            .unwrap()[&local("L1")],
        Assignment::Existing(sid("R1"))
    );
    let duplicate = BTreeMap::from([(pid("P1"), gid("G1")), (pid("P2"), gid("G1"))]);
    assert_eq!(
        m.suggesting_same_names(&duplicate, &BTreeSet::new()),
        Err(Error::InvalidSnapshot)
    );
    let mut s = snapshot();
    s.locals[0].id = local("Café");
    let m = Model::new(s, BTreeMap::new()).unwrap();
    assert_eq!(
        m.suggesting_same_names(&profiles, &BTreeSet::from([local("Cafe\u{301}")])),
        Err(Error::AmbiguousIdentity)
    );
}
fn state() -> mappings::State {
    mappings::State {
        revision: StoreRevision::new(7).unwrap(),
        bindings: BTreeMap::new(),
    }
}
fn binding(id: &str) -> mappings::Binding {
    mappings::Binding {
        remote: sid(id),
        revision: StoreRevision::new(5).unwrap(),
        provenance: mappings::Provenance::Adopted,
    }
}
fn store() -> StoreId {
    StoreId::from_bytes([21; 16])
}
fn op() -> OperationId {
    OperationId::from_bytes([22; 16])
}
#[test]
fn replacing_a_mapping_requires_complete_absence_and_exact_current_evidence() {
    for (skipped, old_present) in [(0, false), (1, false), (0, true), (1, true)] {
        let mut s = snapshot();
        s.skipped_entities = skipped;
        if old_present {
            let mut r = s.remotes[0].clone();
            r.id = sid("old");
            s.remotes.push(r);
        }
        let p = plan(s, Assignment::Existing(sid("R1")));
        let mut state = state();
        state.bindings.insert(lid("L1"), binding("old"));
        let prepared = mappings::prepare(&p, &state, store(), op());
        if skipped != 0 {
            assert_eq!(prepared, Err(mappings::Error::IncompletePreview));
        } else if old_present {
            assert_eq!(prepared, Err(mappings::Error::ConflictingMapping));
        } else {
            let prepared = prepared.unwrap();
            assert_eq!(
                prepared.actions(),
                &[mappings::Action::Bind {
                    local: lid("L1"),
                    expected: Some(binding("old")),
                    remote: sid("R1"),
                    provenance: mappings::Provenance::Adopted
                }]
            );
            prepared.revalidate(p.snapshot(), &state).unwrap();
            state.bindings.get_mut(&lid("L1")).unwrap().revision = StoreRevision::new(6).unwrap();
            assert_eq!(
                prepared.revalidate(p.snapshot(), &state),
                Err(mappings::Error::StaleMapping)
            );
        }
    }
}
#[test]
fn new_identity_retry_requires_this_operation_provenance_not_just_a_missing_remote_row() {
    let p = plan(snapshot(), Assignment::AddAsNew);
    let before = state();
    let prepared = mappings::prepare(&p, &before, store(), op()).unwrap();
    assert!(!prepared.requires_confirmation());
    let mappings::Action::Bind {
        remote, provenance, ..
    } = &prepared.actions()[0]
    else {
        panic!()
    };
    assert_eq!(remote.as_str(), "705e32ed-60be-8d57-8bce-42a19c7fcbc4");
    let mut after = before.clone();
    after.bindings.insert(
        lid("L1"),
        mappings::Binding {
            remote: remote.clone(),
            revision: before.revision,
            provenance: provenance.clone(),
        },
    );
    let retry = mappings::prepare(&p, &after, store(), op()).unwrap();
    assert!(matches!(retry.actions(), [mappings::Action::Keep { .. }]));
    for mode in 0..4 {
        let mut changed = after.clone();
        let b = changed.bindings.get_mut(&lid("L1")).unwrap();
        match mode {
            0 => b.provenance = mappings::Provenance::Adopted,
            1 => b.remote = sid("some-absent-old-identity"),
            2 => {
                b.provenance = mappings::Provenance::Minted {
                    operation: OperationId::from_bytes([23; 16]),
                    ordinal: 0,
                }
            }
            _ => {
                b.provenance = mappings::Provenance::Minted {
                    operation: op(),
                    ordinal: 1,
                }
            }
        }
        assert_eq!(
            mappings::prepare(&p, &changed, store(), op()),
            Err(mappings::Error::ConflictingMapping)
        );
    }
    let mut s = snapshot();
    s.remotes[0].id = remote.clone();
    let p = plan(s, Assignment::AddAsNew);
    assert_eq!(
        mappings::prepare(&p, &after, store(), op()),
        Err(mappings::Error::ConflictingMapping)
    );
}
#[test]
fn identity_allocation_is_finite_domain_separated_and_collision_refusing() {
    assert_eq!(
        generate_space_uuid(store(), op(), 1).as_str(),
        "e34f825e-407c-8454-a6e4-8a0de726b2bb"
    );
    assert_ne!(
        generate_space_uuid(store(), op(), 0).as_str(),
        generate_pin_lineage(store(), op(), 0).as_str()
    );
    assert_ne!(
        generate_space_uuid(store(), op(), 0),
        generate_space_uuid(StoreId::from_bytes([23; 16]), op(), 0)
    );
    let target = generate_space_uuid(store(), op(), 0);
    for visible in [false, true] {
        let mut s = snapshot();
        let mut state = state();
        if visible {
            s.remotes[0].id = target.clone();
        } else {
            state
                .bindings
                .insert(lid("unrelated"), binding(target.as_str()));
        }
        assert_eq!(
            mappings::prepare(&plan(s, Assignment::AddAsNew), &state, store(), op()),
            Err(mappings::Error::AllocationCollision)
        );
    }
}
#[test]
fn mappings_cover_unselected_claims_reserved_names_and_full_revision_changes() {
    let p = plan(snapshot(), Assignment::Existing(sid("R1")));
    let mut s = state();
    s.bindings.insert(lid("other"), binding("R1"));
    assert_eq!(
        mappings::prepare(&p, &s, store(), op()),
        Err(mappings::Error::DuplicateClaim)
    );
    s.bindings.insert(lid("L1"), binding("R1"));
    assert_eq!(
        mappings::prepare(&p, &s, store(), op()),
        Err(mappings::Error::DuplicateClaim)
    );
    for id in ["default-space", "space.incognito.foo"] {
        let mut s = state();
        s.bindings.insert(lid(id), binding("old"));
        assert_eq!(
            mappings::prepare(&p, &s, store(), op()),
            Err(mappings::Error::InvalidState)
        );
    }
    let s = state();
    let prepared = mappings::prepare(&p, &s, store(), op()).unwrap();
    let mut changed = s.clone();
    changed.revision = StoreRevision::new(8).unwrap();
    assert_eq!(
        prepared.revalidate(p.snapshot(), &changed),
        Err(mappings::Error::StaleMapping)
    );
    changed = s;
    changed.bindings.insert(lid("unrelated"), binding("other"));
    assert_eq!(
        prepared.revalidate(p.snapshot(), &changed),
        Err(mappings::Error::StaleMapping)
    );
}
#[test]
fn confirmation_is_bound_to_reviewed_fields_and_existing_bindings_remain_noops() {
    let mut s = snapshot();
    s.remotes[0].name = "Changed".into();
    let p = plan(s, Assignment::Existing(sid("R1")));
    let mut before = state();
    before.bindings.insert(lid("L1"), binding("R1"));
    let prepared = mappings::prepare(&p, &before, store(), op()).unwrap();
    assert!(prepared.requires_confirmation());
    assert_eq!(prepared.overwrites()[0].changes.len(), 1);
    assert_eq!(prepared.overwrites()[0].changes[0].field, Field::Name);
    assert!(matches!(
        prepared.actions(),
        [mappings::Action::Keep { .. }]
    ));
    let mut changed = p.snapshot().clone();
    changed.remotes[0].name = "Newer".into();
    assert_eq!(
        prepared.revalidate(&changed, &before),
        Err(mappings::Error::Review(Error::StaleReview))
    );
}
