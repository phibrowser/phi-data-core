#[test]
fn pinned_swift_canonical_content_comparisons() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/string_equality.json")).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let left = case["left"].as_str().unwrap();
        let right = case["right"].as_str().unwrap();
        assert_eq!(
            phi_core::text::content_equal(left, right),
            case["equal"].as_bool().unwrap(),
            "{left:?} / {right:?}"
        );
    }
}
