use phi_core::{
    rules::{
        convergence::{MAX_INPUT_BYTES, MAX_ROWS},
        landing::Arrival,
        normalization::{self, Error},
    },
    wire::{EntityKind, Message, PhiEntity, Scalar, SettingValue, UrlRuleEntity, value},
};
use serde_json::{Value, json};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
fn arrival(bytes: Vec<u8>) -> Arrival {
    Arrival {
        payload: bytes,
        server_id: "server".into(),
        version: 9,
    }
}

#[test]
fn real_native_normalization_preserves_presence_stamps_unknowns_and_transport() {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/rule_normalization.json")).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 1024);
    let mut changed = 0;
    for (n, c) in cases.iter().enumerate() {
        let o = &c["output"];
        let input = arrival(unhex(o["before"].as_str().unwrap()));
        let out = normalization::arrivals(std::slice::from_ref(&input)).unwrap();
        assert_eq!(out.arrivals.len(), 1);
        let next = &out.arrivals[0];
        assert_eq!(hex(&next.payload), o["after"].as_str().unwrap(), "case {n}");
        assert_eq!(
            json!(
                out.must_republish
                    .iter()
                    .map(|id| id.as_str())
                    .collect::<Vec<_>>()
            ),
            o["normalized"],
            "case {n}"
        );
        assert_eq!(json!(next.server_id), o["server"]);
        assert_eq!(json!(next.version), o["version"]);
        changed += usize::from(input.payload != next.payload);
        // The actual native operation is idempotent, including oneof presence.
        let again = normalization::arrivals(&out.arrivals).unwrap();
        assert_eq!(again.arrivals, out.arrivals);
        assert!(again.must_republish.is_empty());
    }
    assert!(changed > 100);
}

fn raw(identity: &str, host: &str, path: Option<SettingValue>) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::UrlRule(UrlRuleEntity {
            rule_uuid: identity.into(),
            host: Some(SettingValue::string(host, i64::MAX)),
            path_prefix: path,
            ask: Some(SettingValue {
                value: Some(Scalar::Bool(true)),
                updated_at_ms: 33,
                ..Default::default()
            }),
            target_space_uuid: Some(SettingValue::string("account", 55)),
            rank: Some(SettingValue::string("V", 66)),
            ..Default::default()
        })),
        unknown: vec![0xa0, 6, 1],
    }
    .encode()
}
#[test]
fn unchanged_raw_encoding_is_exact_and_changed_views_retain_outer_carriers() {
    let canonical = raw("a", "example.test", None);
    let mut noncanonical = vec![0xa0, 6, 1];
    noncanonical.extend(&canonical[..canonical.len() - 3]);
    assert_ne!(canonical, noncanonical);
    assert_eq!(
        PhiEntity::decode(&canonical),
        PhiEntity::decode(&noncanonical)
    );
    let result = normalization::arrivals(&[arrival(noncanonical.clone())]).unwrap();
    assert_eq!(result.arrivals[0].payload, noncanonical);
    assert!(result.must_republish.is_empty());
    let r = arrival(raw(
        "a",
        " EXAMPLE.TEST. ",
        Some(SettingValue {
            value: Some(Scalar::String("docs%2f".into())),
            updated_at_ms: i64::MIN,
            unknown: vec![0xa0, 6, 8],
        }),
    ));
    let result = normalization::arrivals(&[r]).unwrap();
    let entity = PhiEntity::decode(&result.arrivals[0].payload).unwrap();
    assert_eq!(entity.unknown, vec![0xa0, 6, 1]);
    let Some(EntityKind::UrlRule(e)) = entity.kind else {
        panic!()
    };
    assert_eq!(value(&e.host).str(), "example.test");
    assert_eq!(value(&e.host).updated_at_ms, i64::MAX);
    assert_eq!(value(&e.path_prefix).updated_at_ms, i64::MIN);
    assert_eq!(value(&e.path_prefix).unknown, vec![0xa0, 6, 8]);
    assert_eq!(value(&e.ask).updated_at_ms, 33);
    assert_eq!(value(&e.target_space_uuid).updated_at_ms, 55);
    assert_eq!(value(&e.rank).updated_at_ms, 66);
}

#[test]
fn republish_union_preserves_order_and_does_not_mint_an_empty_identity() {
    let input = vec![
        arrival(raw("b", " EXAMPLE.TEST. ", None)),
        arrival(raw("a", "a.test", None)),
        arrival(raw("b", "b.test", None)),
        arrival(raw("", " EXAMPLE.TEST. ", None)),
    ];
    let out = normalization::arrivals(&input).unwrap();
    assert_eq!(
        out.must_republish
            .into_iter()
            .map(|v| v.as_str().to_owned())
            .collect::<Vec<_>>(),
        ["b"]
    );
    let ids: Vec<_> = out
        .arrivals
        .iter()
        .map(|a| {
            let Some(EntityKind::UrlRule(e)) = PhiEntity::decode(&a.payload).unwrap().kind else {
                panic!()
            };
            e.rule_uuid
        })
        .collect();
    assert_eq!(ids, ["b", "a", "b", ""]);
    assert_eq!(out.arrivals[1], input[1]);
    assert_eq!(out.arrivals[2], input[2]);
}

#[test]
fn malformed_alias_and_aggregate_resource_errors_leave_the_input_intact() {
    let mut input = vec![
        arrival(raw("é", "EXAMPLE.TEST", None)),
        arrival(raw("e\u{301}", "other.test", None)),
    ];
    let original = input.clone();
    assert_eq!(
        normalization::arrivals(&input),
        Err(Error::CanonicalIdentityAlias)
    );
    assert_eq!(input, original);
    input[1].payload = vec![0xff];
    assert_eq!(
        normalization::arrivals(&input),
        Err(Error::InvalidProjection)
    );
    input[1].payload = Vec::new();
    assert_eq!(
        normalization::arrivals(&input),
        Err(Error::InvalidProjection)
    );
    input = vec![arrival(vec![0; MAX_INPUT_BYTES + 1])];
    assert_eq!(normalization::arrivals(&input), Err(Error::Limit));
    input = vec![arrival(Vec::new()); MAX_ROWS + 1];
    assert_eq!(normalization::arrivals(&input), Err(Error::Limit));
}
