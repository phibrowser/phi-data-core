use phi_core::{
    ids::RuleUuid,
    rules::quiescence::{self, Cursor, State},
};

#[test]
fn all_ten_predicates_match_both_native_functions_for_every_combination() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/rule_rest.json")).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 4096);
    let identity = RuleUuid::new("rule".into()).unwrap();
    let mut accepted = 0;
    for case in cases {
        let mask = case["mask"].as_u64().unwrap();
        let has = |bit: u32| mask & (1_u64 << bit) != 0;
        let server: Option<&[u8]> = has(2).then_some(&[]);
        let cursor = Cursor {
            server,
            reconciled: if has(3) { server } else { Some(&[1]) },
            pending_apply: !has(4),
            pending_delete: !has(5),
            pending_tombstone: !has(6),
            entity_id: if has(10) { "server" } else { "" },
        };
        let state = State {
            identity: has(0).then_some(&identity),
            cursor: has(1).then_some(&cursor),
            pending_local_edit: !has(7),
            deleted: !has(8),
            valid_signature: has(9),
            tombstone_this_page: !has(11),
        };
        let actual = quiescence::is_at_rest(&state);
        assert_eq!(actual, case["rest"].as_bool().unwrap(), "mask {mask}");
        accepted += usize::from(actual);
    }
    assert_eq!(accepted, 1);
}

#[test]
fn absent_comparison_view_never_proves_published_rest() {
    let identity = RuleUuid::new("rule".into()).unwrap();
    let mut cursor = Cursor {
        server: None,
        reconciled: None,
        pending_apply: false,
        pending_delete: false,
        pending_tombstone: false,
        entity_id: "server",
    };
    let check = |cursor: &Cursor| {
        quiescence::is_at_rest(&State {
            identity: Some(&identity),
            cursor: Some(cursor),
            pending_local_edit: false,
            deleted: false,
            valid_signature: true,
            tombstone_this_page: false,
        })
    };
    assert!(!check(&cursor));
    cursor.server = Some(&[]);
    assert!(!check(&cursor));
    cursor.reconciled = Some(&[]);
    assert!(check(&cursor));
    cursor.entity_id = "";
    assert!(!check(&cursor));
}
