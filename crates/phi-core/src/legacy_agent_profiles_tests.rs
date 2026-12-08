use super::*;
use serde_json::Value;

/// The rule against the cases recorded from the Mac client at `3d5863f2`:
/// the Profiles that its user-assignable list keeps are exactly the ones that
/// the rule does not give to agents, for the marks that the defaults hold
/// after each case's steps.
#[test]
fn the_rule_follows_the_reviewed_mac_client() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../../compatibility/agent-profiles.json")).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 22);
    for case in cases {
        let name = case["case"].as_str().unwrap();
        let marks = Marks {
            ids: case["stored_ids"].as_array().map(|ids| {
                ids.iter()
                    .map(|id| id.as_str().unwrap().to_owned())
                    .collect()
            }),
            fallback: case["stored_fallback"].as_str().map(str::to_owned),
        };
        let theirs: Vec<&str> = case["assignable"]
            .as_array()
            .unwrap()
            .iter()
            .map(|id| id.as_str().unwrap())
            .collect();
        let ours: Vec<&str> = case["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|profile| {
                !marks.agent(
                    profile["id"].as_str().unwrap(),
                    profile["name"].as_str().unwrap(),
                )
            })
            .map(|profile| profile["id"].as_str().unwrap())
            .collect();
        assert_eq!(ours, theirs, "{name}");
        let ids: Vec<&str> = marks.ids().into_iter().collect();
        let recorded: Vec<&str> = case["agent_only_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|id| id.as_str().unwrap())
            .collect();
        assert_eq!(ids, recorded, "{name}");
    }
}
