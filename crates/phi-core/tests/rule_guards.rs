use phi_core::{
    ids::LocalSpaceId,
    rules::{
        Content,
        guards::{self, Error, Projection, Row},
    },
    timestamp::{LocalTimestamp, Parts},
};
use serde_json::{Value, json};

fn date(v: &Value) -> Option<LocalTimestamp> {
    if v.is_null() {
        return None;
    }
    Some(if let Some(ms) = v["ms"].as_i64() {
        LocalTimestamp::from_unix_milliseconds(ms)
    } else {
        LocalTimestamp::from_apple_reference_bits(
            u64::from_str_radix(v["bits"].as_str().unwrap(), 16).unwrap(),
        )
        .unwrap()
    })
}
fn projection(v: &Value) -> Projection {
    Projection {
        content: Content {
            host: v["host"].as_str().unwrap().into(),
            path: v["path"].as_str().map(str::to_owned),
            ask: v["ask"].as_bool().unwrap(),
        },
        target: v["target"]
            .as_str()
            .map(|s| LocalSpaceId::new(s.into()).unwrap()),
        content_date: date(&v["content_date"]),
        target_date: date(&v["target_date"]),
        order: v["order"].as_i64(),
    }
}
fn row(v: &Value) -> Option<Row> {
    if v.is_null() {
        return None;
    }
    let p = projection(v);
    Some(Row {
        content: p.content,
        target: p.target.unwrap(),
        content_date: p.content_date,
        target_date: p.target_date,
        order: p.order.unwrap(),
        deleted: v["deleted"].as_bool().unwrap(),
    })
}
fn bits(date: Option<LocalTimestamp>) -> Option<String> {
    date.map(|date| {
        let Parts::AppleReferenceSecondsBits(bits) = date.parts() else {
            panic!("native comparison mirror")
        };
        format!("{bits:016x}")
    })
}
fn serialized(p: &Projection) -> Value {
    json!({"host":p.content.host,"path":p.content.path,"ask":p.content.ask,
        "target":p.target.as_ref().map(|s|s.as_str()),"content_date":bits(p.content_date),
        "target_date":bits(p.target_date),"order":p.order})
}

#[test]
fn native_projection_and_guards_match_with_explicit_absent_floor_refusal() {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/rule_guards.json")).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 912);
    let mut refused_floor = 0;
    for (index, case) in cases.iter().enumerate() {
        let input = &case["input"];
        let expected = &case["output"];
        let row = row(&input["row"]);
        let confirmed = projection(&input["confirmed"]);
        let native_same = expected["source_unchanged"].as_bool().unwrap();
        let uncertain_floor = native_same
            && ["content_date", "target_date"].iter().any(|key| {
                input["row"][key]["ms"].as_i64() == Some(i64::MIN)
                    && input["confirmed"][key].is_null()
            });
        assert_eq!(
            guards::source_unchanged(row.as_ref(), &confirmed).unwrap(),
            native_same && !uncertain_floor,
            "source {index}"
        );
        refused_floor += usize::from(uncertain_floor);
        let projected = row
            .as_ref()
            .map(guards::clearing_projection)
            .transpose()
            .unwrap();
        assert_eq!(
            projected.as_ref().map(serialized).unwrap_or(Value::Null),
            expected["projection"],
            "projection {index}"
        );
        let clears = projected
            .as_ref()
            .map(|p| guards::clearing_matches(p, &confirmed))
            .transpose()
            .unwrap()
            .unwrap_or(false);
        assert_eq!(
            clears,
            expected["clears"].as_bool().unwrap(),
            "clears {index}"
        );
    }
    assert_eq!(refused_floor, 4);
    let boundary = &fixture["range_boundary"]["input"];
    assert_eq!(
        guards::source_unchanged(
            row(&boundary["row"]).as_ref(),
            &projection(&boundary["confirmed"])
        ),
        Err(Error::DateRange)
    );
}

fn sample() -> Row {
    Row {
        content: Content {
            host: "É.TEST.".into(),
            path: Some("docs/".into()),
            ask: true,
        },
        target: LocalSpaceId::new("local".into()).unwrap(),
        content_date: Some(LocalTimestamp::from_unix_milliseconds(10)),
        target_date: Some(LocalTimestamp::from_unix_milliseconds(20)),
        order: 3,
        deleted: false,
    }
}
#[test]
fn late_drag_content_and_target_edits_cannot_clear_prior_publication() {
    let original = sample();
    let confirmed = guards::clearing_projection(&original).unwrap();
    assert!(guards::clearing_matches(&confirmed, &confirmed).unwrap());
    let mut current = original.clone();
    current.order += 1;
    assert!(
        !guards::clearing_matches(&guards::clearing_projection(&current).unwrap(), &confirmed)
            .unwrap()
    );
    current = original.clone();
    current.content_date = Some(LocalTimestamp::from_unix_milliseconds(11));
    assert!(!guards::source_unchanged(Some(&current), &confirmed).unwrap());
    current = original;
    current.target = LocalSpaceId::new("other".into()).unwrap();
    assert!(!guards::source_unchanged(Some(&current), &confirmed).unwrap());
    assert!(!guards::source_unchanged(None, &confirmed).unwrap());
    current.deleted = true;
    assert!(!guards::source_unchanged(Some(&current), &confirmed).unwrap());
    let mut incomplete = confirmed.clone();
    incomplete.order = None;
    assert!(!guards::clearing_matches(&confirmed, &incomplete).unwrap());
    incomplete = confirmed.clone();
    incomplete.target = None;
    assert!(!guards::clearing_matches(&confirmed, &incomplete).unwrap());
}
#[test]
fn ambiguous_target_identity_and_unprojectable_dates_never_prove_equality() {
    let mut row = sample();
    row.target = LocalSpaceId::new("é".into()).unwrap();
    let mut captured = guards::clearing_projection(&row).unwrap();
    captured.target = Some(LocalSpaceId::new("e\u{301}".into()).unwrap());
    assert_eq!(
        guards::source_unchanged(Some(&row), &captured),
        Err(Error::TargetAlias)
    );
    assert_eq!(
        guards::clearing_matches(&guards::clearing_projection(&row).unwrap(), &captured),
        Err(Error::TargetAlias)
    );
    row.content_date = Some(LocalTimestamp::from_unix_milliseconds(i64::MAX));
    let captured = guards::clearing_projection(&row).unwrap();
    assert_eq!(
        guards::clearing_matches(&captured, &captured),
        Err(Error::DateRange)
    );
}

#[test]
fn oversized_projection_cannot_bypass_validation_even_with_equal_content() {
    let mut row = sample();
    row.content.host = "x".repeat(phi_core::rules::convergence::MAX_INPUT_BYTES);
    assert_eq!(guards::clearing_projection(&row), Err(Error::Limit));
    let captured = Projection {
        content: row.content.clone(),
        target: Some(row.target.clone()),
        content_date: row.content_date,
        target_date: row.target_date,
        order: Some(row.order),
    };
    assert_eq!(
        guards::clearing_matches(&captured, &captured),
        Err(Error::Limit)
    );
    assert_eq!(
        guards::source_unchanged(Some(&row), &captured),
        Err(Error::Limit)
    );
}
