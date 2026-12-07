use phi_core::{
    settings::default_space::{Candidate, apply, current},
    timestamp::LocalTimestamp,
};
use serde_json::{Value, json};

#[test]
fn default_space_role_matches_native_selection_and_apply_without_authoring_account_values() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../compatibility/default-space-role.json"
    ))
    .unwrap();
    for case in reference["cases"].as_array().unwrap() {
        let candidates = reference["inputs"][case["list"].as_u64().unwrap() as usize]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                let date = &r["date"];
                let created = match date["kind"].as_str().unwrap() {
                    "apple" => LocalTimestamp::from_apple_reference_bits(
                        date["bits"].as_str().unwrap().parse().unwrap(),
                    )
                    .unwrap(),
                    "milliseconds" => {
                        LocalTimestamp::from_unix_milliseconds(date["value"].as_i64().unwrap())
                    }
                    "nanoseconds" => LocalTimestamp::from_unix_seconds_and_nanoseconds(
                        date["seconds"].as_i64().unwrap(),
                        date["nanos"].as_u64().unwrap() as u32,
                    )
                    .unwrap(),
                    _ => panic!(),
                };
                Candidate {
                    local: r["local"].as_str().unwrap(),
                    order: r["order"].as_i64().unwrap(),
                    created,
                }
            })
            .collect::<Vec<_>>();
        let persisted = case["persisted"].as_str();
        assert_eq!(
            json!(current(persisted, &candidates)),
            case["before"],
            "{case}"
        );
        let resolved = match case["remote"].as_str() {
            Some("wire-a") => Some("local-a"),
            Some("wire-b") => Some("local-b"),
            Some("default-space") => Some("default-space"),
            _ => None,
        };
        let change = apply(persisted, &candidates, resolved);
        let saved = change.as_deref().or(persisted);
        assert_eq!(json!(saved), case["saved"], "{case}");
        assert_eq!(json!(current(saved, &candidates)), case["after"], "{case}");
        assert_eq!(
            json!(change.into_iter().collect::<Vec<_>>()),
            case["themes"],
            "{case}"
        );
    }
}
