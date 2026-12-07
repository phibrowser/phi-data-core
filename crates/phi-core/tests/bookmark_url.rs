use phi_core::url_input::legacy_mac_input;
use serde_json::Value;

#[test]
fn independent_foundation_bookmark_inputs() {
    let source: Value = serde_json::from_str(include_str!("fixtures/bookmark_url.json")).unwrap();
    check(&source, 1234);
}

#[test]
fn independent_foundation_component_edges() {
    let source: Value =
        serde_json::from_str(include_str!("fixtures/bookmark_url_edges.json")).unwrap();
    check(&source, 1152);
}

#[test]
fn independent_foundation_deterministic_stress_cases() {
    let source: Value =
        serde_json::from_str(include_str!("fixtures/bookmark_url_stress.json")).unwrap();
    check(&source, 6144);
}

#[test]
fn independent_foundation_icu_boundaries() {
    let source: Value =
        serde_json::from_str(include_str!("fixtures/bookmark_url_icu.json")).unwrap();
    check(&source, 160);
}

fn check(source: &Value, count: usize) {
    assert_eq!(
        source["source_revision"],
        "686381487f281e9cd6278bd002666a5fef1f283b"
    );
    let cases = source["cases"].as_array().unwrap();
    assert_eq!(cases.len(), count);
    for case in cases {
        assert_eq!(
            legacy_mac_input(case["input"].as_str()).as_deref(),
            case["output"].as_str(),
            "input {:?}",
            case["input"]
        );
        if let Some(serialized) = case["output"].as_str() {
            assert!(
                phi_core::url_input::is_serialized(serialized),
                "serialized output {serialized:?}"
            );
        }
    }
}
