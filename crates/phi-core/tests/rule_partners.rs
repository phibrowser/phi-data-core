use phi_core::{
    ids::{LocalSpaceId, RuleUuid, SpaceUuid},
    rules::{
        Content,
        convergence::Row,
        partners::{self, Signature},
    },
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

fn id(raw: &str) -> RuleUuid {
    RuleUuid::new(raw.into()).unwrap()
}
fn row(raw: &str, host: &str, partner: Option<&str>) -> Row {
    Row {
        identity: Some(id(raw)),
        bucket: LocalSpaceId::new("local".into()).unwrap(),
        owner: Some(SpaceUuid::new("owner".into()).unwrap()),
        content: Content {
            host: host.into(),
            path: None,
            ask: false,
        },
        merge_partner: partner.map(id),
    }
}
fn parse_row(v: &Value) -> Row {
    let mut r = row(
        v["syncId"].as_str().unwrap(),
        v["host"].as_str().unwrap(),
        v["mergePartnerSyncId"].as_str(),
    );
    r.content.path = v["pathPrefix"].as_str().map(str::to_owned);
    r.owner = v["owner"]
        .as_str()
        .map(|s| SpaceUuid::new(s.into()).unwrap());
    r
}
fn identities(v: &Value) -> BTreeSet<RuleUuid> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| id(s.as_str().unwrap()))
        .collect()
}

#[test]
fn native_pointer_passes_match_with_pre_and_post_deletion_anchor_domains() {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/rule_partners.json")).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 3072);
    for (index, case) in cases.iter().enumerate() {
        let input = &case["input"];
        let mut live: Vec<_> = input["live"]
            .as_array()
            .unwrap()
            .iter()
            .map(parse_row)
            .collect();
        let mut anchors: Vec<_> = input["anchors"]
            .as_array()
            .unwrap()
            .iter()
            .map(parse_row)
            .collect();
        let before: BTreeMap<_, _> = input["before"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                let content = Content {
                    host: p["host"].as_str().unwrap().into(),
                    path: p["path"].as_str().map(str::to_owned),
                    ask: false,
                };
                (
                    id(p["identity"].as_str().unwrap()),
                    Signature::new(
                        &content,
                        &SpaceUuid::new(p["owner"].as_str().unwrap().into()).unwrap(),
                    )
                    .unwrap(),
                )
            })
            .collect();
        let landed = identities(&input["landed"]);
        let published = identities(&input["published"]);
        let result = partners::plan(&live, Some(&anchors), &landed, &published, &before).unwrap();
        let actual: BTreeMap<_, _> = result
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        assert_eq!(
            serde_json::to_value(actual).unwrap(),
            case["output"],
            "case {index}"
        );
        live.reverse();
        anchors.reverse();
        assert_eq!(
            partners::plan(&live, Some(&anchors), &landed, &published, &before).unwrap(),
            result
        );
        for identity in result.keys() {
            assert!(live.iter().any(|r| r.identity.as_ref() == Some(identity)));
        }
    }
}

#[test]
fn second_pass_can_replace_newly_dangling_pointer_but_preserves_every_live_target() {
    let anchors = vec![
        row("a", "one", None),
        row("b", "two", None),
        row("c", "one", None),
        row("d", "two", None),
    ];
    let live = anchors[1..].to_vec();
    let published = [id("a"), id("b"), id("c"), id("d")].into_iter().collect();
    let signature =
        Signature::new(&anchors[0].content, anchors[0].owner.as_ref().unwrap()).unwrap();
    let before = [(id("b"), signature.clone()), (id("c"), signature)]
        .into_iter()
        .collect();
    let result =
        partners::plan(&live, Some(&anchors), &BTreeSet::new(), &published, &before).unwrap();
    assert_eq!(
        result,
        [(id("c"), id("b")), (id("d"), id("b"))]
            .into_iter()
            .collect()
    );
    let mut live = live;
    live[1].merge_partner = Some(id("inert"));
    let mut inert = row("inert", "ignored", None);
    inert.owner = None;
    live.push(inert);
    let result = partners::plan(&live, None, &BTreeSet::new(), &published, &before).unwrap();
    assert!(!result.contains_key(&id("c")));
}

#[test]
fn no_evidence_means_no_new_partner_and_aliases_are_refused() {
    let rows = [row("a", "one", None), row("b", "one", None)];
    assert!(
        partners::plan(
            &rows,
            None,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeMap::new()
        )
        .unwrap()
        .is_empty()
    );
    let rows = [row("é", "one", None), row("e\u{301}", "one", None)];
    assert!(
        partners::plan(
            &rows,
            None,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeMap::new()
        )
        .is_err()
    );
}

#[test]
fn historical_evidence_cannot_hide_identity_aliases_or_exceed_the_plan_budget() {
    use phi_core::rules::convergence::{Error, MAX_INPUT_BYTES};
    let rows = [row("é", "one", None)];
    let landed = [id("e\u{301}")].into_iter().collect();
    assert_eq!(
        partners::plan(&rows, None, &landed, &BTreeSet::new(), &BTreeMap::new()),
        Err(Error::CanonicalIdentityAlias)
    );
    let anchors = [row("a", "one", None), row("a", "two", None)];
    assert_eq!(
        partners::plan(
            &rows,
            Some(&anchors),
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeMap::new()
        ),
        Err(Error::DuplicateIdentity)
    );
    let mut oversized = row("a", "one", None);
    oversized.content.path = Some("x".repeat(MAX_INPUT_BYTES));
    assert_eq!(
        Signature::new(&oversized.content, oversized.owner.as_ref().unwrap()),
        Err(Error::Limit)
    );
    assert_eq!(
        partners::plan(
            &[oversized],
            None,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeMap::new()
        ),
        Err(Error::Limit)
    );
}
