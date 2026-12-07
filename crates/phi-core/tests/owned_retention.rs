use phi_core::sync::owned_retention::{Action, cascade};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn owned_retention_matches_all_original_native_schedules_and_retained_bytes() {
    let reference: Value =
        serde_json::from_str(include_str!("../../../compatibility/owned-retention.json")).unwrap();
    let original = reference["cases"]["gate"][0]["table"].clone();
    for (name, expected) in reference["cases"].as_object().unwrap() {
        let mut table = original.clone();
        let mut saves = 0;
        let mut rehomed = 0;
        let claimed = BTreeSet::from(["live-new", "live-unresolved", "live-same", "pending-live"]);
        let mut owners = BTreeMap::from([
            ("live-new", "new"),
            ("live-same", "old"),
            ("pending-live", "future"),
        ]);
        let mut observed = vec![];
        for pass in 0..expected.as_array().unwrap().len() {
            if pass == 1 && name == "pending-retry" {
                table["cursors"]["pending-missing"]
                    .as_object_mut()
                    .unwrap()
                    .remove("pendingApply");
            }
            if pass == 1 && name == "resolve-retry" {
                owners.insert("live-unresolved", "new");
            }
            let enabled = !matches!(
                name.as_str(),
                "gate" | "no-store" | "stopped" | "failed-round-read" | "failed-live-read"
            );
            let purged = name != "purge-later" || pass == 1;
            let mut changes = 0;
            if enabled {
                let mut next = table["cursors"].as_object().unwrap().clone();
                for (id, c) in table["cursors"].as_object().unwrap() {
                    let owner = c["ownerUuid"].as_str();
                    match cascade(
                        owner,
                        purged && owner == Some("old"),
                        c.get("pendingApply").is_some(),
                        claimed.contains(id.as_str()),
                        owners.get(id.as_str()).copied(),
                    ) {
                        Action::Keep => {}
                        Action::Drop => {
                            next.remove(id);
                            changes += 1;
                        }
                        Action::Rehome(owner) => {
                            next.get_mut(id).unwrap()["ownerUuid"] = json!(owner);
                            rehomed += 1;
                            changes += 1;
                        }
                    }
                }
                table["cursors"] = Value::Object(next);
            }
            if changes > 0 {
                saves += 1;
            }
            observed.push(json!({"table":table,"saves":saves,"rehomed":rehomed}));
        }
        assert_eq!(Value::Array(observed), *expected, "{name}");
    }
}
