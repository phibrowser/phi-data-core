use phi_core::sync::profile_deletion::{self as policy, Cursor, DeleteCommit, LocalPresence};
use serde_json::{Value, json};

fn yes(v: &Value, k: &str) -> bool {
    v[k].as_bool().unwrap_or(false)
}
fn cursor(v: &Value) -> Cursor {
    Cursor {
        id: v["id"].as_str().map(str::to_owned),
        version: v["version"].as_i64().unwrap_or(0),
        server: v["server"].is_string(),
        pending_apply: v["pending_apply"].is_string(),
        pending_projection: v["pending_projection"].is_string(),
        deleted: v["deleted"].as_i64(),
        purged: v["purged"].as_i64(),
        first_deferred: v["first_deferred"].as_i64(),
        deleted_before_publish: v["deleted_before_publish"].as_bool(),
        pending_delete: yes(v, "pending_delete"),
        pending_tombstone: yes(v, "pending_tombstone"),
        delete_rejections: v["delete_rejections"].as_u64().unwrap_or(0),
        defer_rounds: v["defer_rounds"].as_u64().unwrap_or(0),
    }
}

#[test]
fn local_intent_commit_and_retention_match_frozen_native_cursor_transitions() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../compatibility/profile-deletion-lifecycle.json"
    ))
    .unwrap();
    assert_eq!(fixture["cases"].as_array().unwrap().len(), 36);
    for row in fixture["cases"].as_array().unwrap() {
        // Live commit merge ownership is already tested by the metadata publisher.
        if row["name"].as_str().unwrap().starts_with("live-") {
            continue;
        }
        let mut c = row["profiles"].get("p").map(cursor);
        let mut intent = row["intents"].get("p").is_some();
        let mut present = row["present"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "local");
        let mut in_flight = row["deleting"].as_array().unwrap().iter().any(|v| v == "p");
        let created = row["created"]["local"].as_i64();
        let mut drained = false;
        let mut cleaned = vec![];
        let mut finished = vec![];
        let mut dropped = vec![];
        let mut writes = 0;
        let mut mapped = row["mappings"].get("local").is_some();
        for (step, expected) in row["steps"]
            .as_array()
            .unwrap()
            .iter()
            .zip(row["observations"].as_array().unwrap())
        {
            let now = step["now"].as_i64().unwrap();
            if let Some(v) = step["drained"].as_bool() {
                drained = v
            }
            if let Some(v) = step["present"].as_array() {
                present = v.iter().any(|v| v == "local")
            }
            if let Some(v) = step["deleting"].as_array() {
                in_flight = v.iter().any(|v| v == "p")
            }
            let write_ok = step["write_ok"].as_bool() != Some(false);
            match step["action"].as_str().unwrap() {
                "reconcile"
                    if !yes(step, "stopped") && step["enumerated"].as_bool() != Some(false) =>
                {
                    if intent {
                        let presence = if in_flight || !step["fresh"].is_array() {
                            LocalPresence::Unknown
                        } else if step["fresh"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|v| v == "local")
                        {
                            LocalPresence::Present
                        } else {
                            LocalPresence::Absent
                        };
                        let p = policy::reconcile_local(
                            c.clone().unwrap_or_default(),
                            presence,
                            drained,
                            now,
                        )
                        .unwrap();
                        if p.cleanup {
                            cleaned.push("local")
                        }
                        if p.write {
                            writes += 1;
                            if write_ok {
                                c = Some(p.cursor)
                            }
                        }
                        if p.finish && (!p.write || write_ok) {
                            intent = false;
                            finished.push("p")
                        }
                    } else if let Some(old) = c.clone()
                        && let Some(next) =
                            policy::retry_surviving_local(old, mapped && present, created).unwrap()
                    {
                        writes += 1;
                        if write_ok {
                            c = Some(next)
                        }
                    }
                }
                "commit" => {
                    let outcome = match step["outcome"].as_str().unwrap() {
                        "accepted" => DeleteCommit::Accepted {
                            id: step["id"].as_str().unwrap_or("ack").into(),
                            version: step["version"].as_i64().unwrap_or(2),
                        },
                        "invalid" => DeleteCommit::Invalid,
                        "conflict" => DeleteCommit::Conflict,
                        _ => DeleteCommit::Rejected,
                    };
                    c = Some(
                        policy::delete_commit(c.clone().unwrap_or_default(), outcome, now).unwrap(),
                    );
                }
                "sweep" => {
                    if let Some(old) = c.clone()
                        && let Some(next) = policy::purge_deleted(old, now).unwrap()
                    {
                        writes += 1;
                        if write_ok {
                            c = Some(next);
                            if mapped && !present && !yes(step, "stopped") {
                                mapped = false;
                                dropped.push("local")
                            }
                        }
                    }
                }
                _ => {}
            }
            assert_eq!(
                c,
                expected["profiles"].get("p").map(cursor),
                "{} / {step}",
                row["name"]
            );
            assert_eq!(json!(cleaned), expected["cleaned"], "{}", row["name"]);
            assert_eq!(json!(finished), expected["finished"], "{}", row["name"]);
            assert_eq!(json!(dropped), expected["dropped"], "{}", row["name"]);
            assert_eq!(json!(writes), expected["writes"], "{}", row["name"]);
            assert_eq!(
                intent,
                expected["intents"].get("p").is_some(),
                "{}",
                row["name"]
            );
        }
    }
}

#[test]
fn uncertainty_never_finishes_by_replay_age_and_retention_uses_strict_wall_boundary() {
    let c = Cursor {
        id: Some("p".into()),
        version: 1,
        pending_delete: true,
        deleted: Some(1),
        ..Default::default()
    };
    for now in [0, 1, i64::MAX] {
        let plan = policy::reconcile_local(c.clone(), LocalPresence::Unknown, true, now).unwrap();
        assert_eq!(plan.cursor, c);
        assert!(!plan.write && !plan.finish && !plan.cleanup);
        assert!(policy::purge_deleted(c.clone(), now).unwrap().is_none());
    }
    let c = Cursor {
        deleted: Some(50),
        ..Default::default()
    };
    assert!(
        policy::purge_deleted(c.clone(), 50 + policy::RETENTION_MS)
            .unwrap()
            .is_none()
    );
    assert!(
        policy::purge_deleted(c, 51 + policy::RETENTION_MS)
            .unwrap()
            .is_some()
    );
}

#[test]
fn lifecycle_refuses_invalid_clocks_and_refusal_counter_overflow() {
    assert!(policy::reconcile_local(Cursor::default(), LocalPresence::Absent, true, -1).is_err());
    assert!(
        policy::delete_commit(
            Cursor::default(),
            DeleteCommit::Accepted {
                id: "x".into(),
                version: -1
            },
            0
        )
        .is_err()
    );
    assert!(
        policy::delete_commit(
            Cursor {
                delete_rejections: u64::MAX,
                ..Default::default()
            },
            DeleteCommit::Invalid,
            0
        )
        .is_err()
    );
    assert!(
        policy::purge_deleted(
            Cursor {
                deleted: Some(-1),
                ..Default::default()
            },
            0
        )
        .is_err()
    );
    assert!(policy::retry_surviving_local(Cursor::default(), true, Some(-1)).is_err());
}
