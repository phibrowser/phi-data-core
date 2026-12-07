use phi_core::{
    ids::{LocalSpaceId, RuleUuid, SpaceUuid},
    rules::{
        Content, convergence,
        partners::Signature,
        selection::{self, Row, Selection},
    },
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

fn id(value: &str) -> RuleUuid {
    RuleUuid::new(value.into()).unwrap()
}
fn content(host: &Value, path: &Value) -> Content {
    Content {
        host: host.as_str().unwrap().into(),
        path: path.as_str().map(str::to_owned),
        ask: false,
    }
}
fn rows(value: &Value) -> Vec<Row> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|r| Row {
            values: convergence::Row {
                identity: r["syncId"].as_str().map(id),
                bucket: LocalSpaceId::new("local".into()).unwrap(),
                owner: r["owner"]
                    .as_str()
                    .map(|s| SpaceUuid::new(s.into()).unwrap()),
                content: content(&r["host"], &r["pathPrefix"]),
                merge_partner: r["mergePartnerSyncId"].as_str().map(id),
            },
            deleted: r["deleted"].as_bool().unwrap(),
        })
        .collect()
}

#[test]
fn partner_selection_matches_native_pointer_fallback_and_busy_search() {
    let reference: Value =
        serde_json::from_str(include_str!("fixtures/rule_partner_selection.json")).unwrap();
    let cases = reference["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 1472);
    for (index, case) in cases.iter().enumerate() {
        let input = &case["input"];
        let rows = rows(&input["rows"]);
        let rest = input["rest"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| id(v.as_str().unwrap()))
            .collect();
        let baseline = input["baseline"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| {
                (
                    id(v["identity"].as_str().unwrap()),
                    Signature::new(
                        &content(&v["host"], &v["path"]),
                        &SpaceUuid::new(v["owner"].as_str().unwrap().into()).unwrap(),
                    )
                    .unwrap(),
                )
            })
            .collect();
        let expected = Selection {
            partners: case["output"]["partners"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(a, b)| (id(a), id(b.as_str().unwrap())))
                .collect(),
            busy: case["output"]["busy"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| id(v.as_str().unwrap()))
                .collect(),
        };
        assert_eq!(
            selection::select(&rows, &rest, &baseline),
            Ok(expected),
            "case {index}"
        );
    }
}

#[test]
fn partner_selection_refuses_duplicate_and_canonical_alias_inputs() {
    let mut row = Row {
        values: convergence::Row {
            identity: Some(id("é")),
            bucket: LocalSpaceId::new("local".into()).unwrap(),
            owner: None,
            content: Content {
                host: "a.test".into(),
                path: None,
                ask: false,
            },
            merge_partner: None,
        },
        deleted: true,
    };
    assert_eq!(
        selection::select(
            &[row.clone(), row.clone()],
            &BTreeSet::new(),
            &BTreeMap::new()
        ),
        Err(convergence::Error::DuplicateIdentity)
    );
    row.values.merge_partner = Some(id("e\u{301}"));
    assert_eq!(
        selection::select(&[row], &BTreeSet::new(), &BTreeMap::new()),
        Err(convergence::Error::CanonicalIdentityAlias)
    );
}
