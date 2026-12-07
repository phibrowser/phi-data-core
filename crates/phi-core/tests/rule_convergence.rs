use phi_core::{
    ids::{LocalSpaceId, RuleUuid, SpaceUuid},
    rules::{
        Content,
        convergence::{self, Error, Row},
    },
    timestamp::{LocalTimestamp, Parts},
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

fn id(value: &str) -> RuleUuid {
    RuleUuid::new(value.into()).unwrap()
}

fn row(identity: &str, host: &str, ask: bool) -> Row {
    Row {
        identity: Some(id(identity)),
        bucket: LocalSpaceId::new("one".into()).unwrap(),
        owner: Some(SpaceUuid::new("owner".into()).unwrap()),
        content: Content {
            host: host.into(),
            path: None,
            ask,
        },
        merge_partner: None,
    }
}

#[test]
fn pinned_native_whole_group_reduction_including_date_boundaries_and_permutations() {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/rule_convergence.json")).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2244);
    for (index, case) in cases.iter().enumerate() {
        let input = &case["input"];
        let mut rows: Vec<_> = input["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| Row {
                identity: r["syncId"].as_str().map(id),
                bucket: LocalSpaceId::new(r["spaceId"].as_str().unwrap().into()).unwrap(),
                owner: input["owners"][r["spaceId"].as_str().unwrap()]
                    .as_str()
                    .map(|s| SpaceUuid::new(s.into()).unwrap()),
                content: Content {
                    host: r["host"].as_str().unwrap().into(),
                    path: r["pathPrefix"].as_str().map(str::to_owned),
                    ask: r["askBeforeRouting"].as_bool().unwrap(),
                },
                merge_partner: r["mergePartnerSyncId"].as_str().map(id),
            })
            .collect();
        let rest: BTreeSet<_> = input["atRest"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| id(s.as_str().unwrap()))
            .collect();
        let stamps: BTreeMap<_, _> = input["stamps"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(key, v)| {
                (
                    id(key),
                    LocalTimestamp::from_unix_milliseconds(v.as_i64().unwrap()),
                )
            })
            .collect();
        let plan = convergence::plan(&rows, &rest, &stamps).unwrap();
        let actual = json!({
            "writes":plan.content.iter().map(|w| {
                let Parts::AppleReferenceSecondsBits(bits) = w.date.parts() else { panic!("native Date mirror") };
                assert!(rest.contains(&w.source));
                json!({"identity":w.identity.as_str(), "host":w.content.host,
                    "path":w.content.path,"ask":w.content.ask,"date_bits":format!("{bits:016x}")})
            }).collect::<Vec<_>>(),
            "deletes":plan.deletes.iter().map(|d| json!({"identity":d.identity.as_str(),
                "partner":d.partner.as_str()})).collect::<Vec<_>>(),
            "cleared":plan.cleared.iter().map(|i| i.as_str()).collect::<Vec<_>>(),
            "collapsed":plan.deletes.len(),
            "buckets":plan.buckets.iter().map(|i| i.as_str()).collect::<Vec<_>>(),
        });
        assert_eq!(actual, case["output"], "native case {index}");
        rows.reverse();
        assert_eq!(
            convergence::plan(&rows, &rest, &stamps).unwrap(),
            plan,
            "reversed {index}"
        );
        for deleted in &plan.deletes {
            assert!(rest.contains(&deleted.identity));
            assert!(rest.contains(&deleted.partner));
            assert!(!plan.deletes.iter().any(|d| d.identity == deleted.partner));
        }
    }
}

#[test]
fn winner_and_content_source_are_distinct_and_unsettled_members_survive() {
    let mut rows = vec![
        row("a", "É.test.", false),
        row("b", "E\u{301}.TEST", true),
        row("c", "é.test", false),
    ];
    let rest = [id("a"), id("b")].into_iter().collect();
    let stamps = [
        (id("a"), LocalTimestamp::from_unix_milliseconds(10)),
        (id("b"), LocalTimestamp::from_unix_milliseconds(20)),
        (id("c"), LocalTimestamp::from_unix_milliseconds(i64::MAX)),
    ]
    .into_iter()
    .collect();
    let result = convergence::plan(&rows, &rest, &stamps).unwrap();
    assert_eq!(result.content.len(), 1);
    assert_eq!(result.content[0].identity, id("a"));
    assert_eq!(result.content[0].source, id("b"));
    assert_eq!(result.content[0].content.host, "e\u{301}.test");
    assert!(result.content[0].content.ask);
    assert_eq!(result.deletes.len(), 1);
    assert_eq!(result.deletes[0].identity, id("b"));
    // The unsettled member prevents singleton-pointer clearing on a later pass.
    rows.remove(1);
    rows[0].merge_partner = Some(id("gone"));
    assert!(
        convergence::plan(&rows, &rest, &stamps)
            .unwrap()
            .cleared
            .is_empty()
    );
    rows.pop();
    assert_eq!(
        convergence::plan(&rows, &rest, &stamps).unwrap().cleared,
        vec![id("a")]
    );
}

#[test]
fn malformed_identity_aliases_and_bounded_inputs_produce_no_partial_plan() {
    let rest = BTreeSet::new();
    let stamps = BTreeMap::new();
    assert_eq!(
        convergence::plan(
            &[row("a", "t", false), row("a", "u", false)],
            &rest,
            &stamps
        ),
        Err(Error::DuplicateIdentity)
    );
    assert_eq!(
        convergence::plan(
            &[row("é", "t", false), row("e\u{301}", "u", false)],
            &rest,
            &stamps
        ),
        Err(Error::CanonicalIdentityAlias)
    );
    let too_large = row("a", &"x".repeat(convergence::MAX_INPUT_BYTES), false);
    assert_eq!(
        convergence::plan(&[too_large], &rest, &stamps),
        Err(Error::Limit)
    );
    let mut a = row("a", "t", false);
    let mut b = row("b", "t", false);
    a.owner = Some(SpaceUuid::new("é".into()).unwrap());
    b.owner = Some(SpaceUuid::new("e\u{301}".into()).unwrap());
    assert_eq!(
        convergence::plan(&[a, b], &rest, &stamps),
        Err(Error::CanonicalIdentityAlias)
    );
}
