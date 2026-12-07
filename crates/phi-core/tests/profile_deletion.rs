use phi_core::sync::profile_deletion::{
    self as policy, Action, Blockers, Cursor, Local, LocalIntent, NativeResult, Space,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

fn yes(row: &Value, key: &str) -> bool {
    row[key].as_bool().unwrap_or(false)
}
fn cursor(row: &Value) -> Cursor {
    Cursor {
        id: row["id"].as_str().map(str::to_owned),
        version: row["version"].as_i64().unwrap_or(0),
        server: yes(row, "server"),
        pending_apply: yes(row, "pending_apply"),
        pending_projection: yes(row, "pending_projection"),
        deleted: row["deleted"].as_i64(),
        purged: row["purged"].as_i64(),
        first_deferred: row["first_deferred"].as_i64(),
        deleted_before_publish: row["deleted_before_publish"].as_bool(),
        pending_delete: yes(row, "pending_delete"),
        pending_tombstone: yes(row, "pending_tombstone"),
        delete_rejections: row["delete_rejections"].as_u64().unwrap_or(0),
        defer_rounds: row["defer_rounds"].as_u64().unwrap_or(0),
    }
}
fn project(c: &Cursor) -> Value {
    json!({"id":c.id,"version":c.version,"server":c.server,"pending_apply":c.pending_apply,
        "pending_projection":c.pending_projection,"deleted":c.deleted,"purged":c.purged,"first_deferred":c.first_deferred,
        "deleted_before_publish":c.deleted_before_publish,"pending_delete":c.pending_delete,
        "pending_tombstone":c.pending_tombstone,"delete_rejections":c.delete_rejections,"defer_rounds":c.defer_rounds})
}
fn strings(value: &Value) -> BTreeSet<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect()
}
fn blockers(row: &Value, spaces: &Value) -> Blockers {
    Blockers {
        is_default: yes(row, "default"),
        persistent_agent: yes(row, "persistent_agent"),
        running_agent: yes(row, "running_agent"),
        importing: yes(row, "importing"),
        spaces: row["spaces"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|id| {
                let Some(id) = id.as_str() else {
                    return Space::Unmapped;
                };
                let Some(s) = spaces.get(id) else {
                    return Space::Unknown;
                };
                if yes(s, "hidden") || s["deleted"].is_number() || s["purged"].is_number() {
                    Space::Hidden
                } else if yes(s, "pending_delete") || yes(s, "pending_tombstone") {
                    Space::PendingDeletion
                } else {
                    Space::Live
                }
            })
            .collect(),
    }
}

#[test]
fn frozen_swift_tombstone_schedules_match_every_cursor_and_effect_observation() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../../compatibility/profile-deletion.json")).unwrap();
    assert_eq!(fixture["traces"].as_array().unwrap().len(), 62);
    for row in fixture["traces"].as_array().unwrap() {
        let mut cursors: BTreeMap<String, Cursor> = row["profiles"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(id, c)| (id.clone(), cursor(c)))
            .collect();
        let mappings: BTreeMap<String, String> =
            serde_json::from_value(row["mappings"].clone()).unwrap();
        let mut intents: BTreeMap<String, String> =
            serde_json::from_value(row["intents"].clone()).unwrap();
        let mut results: BTreeMap<String, VecDeque<bool>> =
            serde_json::from_value(row["delete_results"].clone()).unwrap();
        let mut present = strings(&row["present"]);
        let mut deleting = strings(&row["deleting"]);
        let mut blockers_rows = row["blockers"].clone();
        let mut unreadable = BTreeSet::from(["p".to_owned()]);
        let mut calls: Vec<String> = vec![];
        let mut cleaned: Vec<Vec<String>> = vec![];
        let mut finished: Vec<String> = vec![];
        for (step, expected) in row["steps"]
            .as_array()
            .unwrap()
            .iter()
            .zip(row["observations"].as_array().unwrap())
        {
            let now = step["now"].as_i64().unwrap();
            if step.get("deleting").is_some() {
                deleting = strings(&step["deleting"]);
            }
            if step.get("blockers").is_some() {
                blockers_rows = step["blockers"].clone();
            }
            if !yes(step, "stopped") {
                let mut work: Vec<(String, String, i64)> = step["tombstones"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|t| {
                        (
                            t["uuid"].as_str().unwrap().to_owned(),
                            t["id"].as_str().unwrap().to_owned(),
                            t["version"].as_i64().unwrap(),
                        )
                    })
                    .collect();
                let listed: BTreeSet<_> = work.iter().map(|(id, _, _)| id.clone()).collect();
                for (id, c) in &cursors {
                    if c.pending_tombstone && !listed.contains(id) {
                        work.push((id.clone(), c.id.clone().unwrap_or_default(), c.version));
                    }
                }
                for (id, server, version) in work {
                    let local = mappings
                        .iter()
                        .find_map(|(local, remote)| (remote == &id).then_some(local.clone()));
                    let state = match &local {
                        None => Local::Unmapped,
                        Some(local) if !present.contains(local) => Local::Absent,
                        Some(local) => {
                            Local::Present(blockers(&blockers_rows[local], &row["spaces"]))
                        }
                    };
                    let intent = if intents.contains_key(&id) {
                        if deleting.contains(&id) {
                            LocalIntent::InFlight
                        } else {
                            LocalIntent::Completed
                        }
                    } else {
                        LocalIntent::None
                    };
                    let mut plan = policy::tombstone(
                        cursors.get(&id).cloned().unwrap_or_default(),
                        &server,
                        version,
                        state,
                        intent,
                        now,
                    )
                    .unwrap();
                    if plan.action == Action::Ignore {
                        continue;
                    }
                    unreadable.remove(&id);
                    if plan.action == Action::Delete {
                        let local = local.as_ref().unwrap();
                        calls.push(local.clone());
                        let success = results
                            .get_mut(local)
                            .and_then(VecDeque::pop_front)
                            .unwrap_or(true);
                        if success {
                            present.remove(local);
                        }
                        plan = policy::native_result(
                            plan.cursor,
                            if success {
                                NativeResult::Deleted
                            } else {
                                NativeResult::NotDeleted
                            },
                            now,
                        )
                        .unwrap();
                    }
                    if let Action::Finalize {
                        cleanup,
                        finish_intent,
                    } = plan.action
                    {
                        if cleanup {
                            let mut record = vec![local.unwrap()];
                            record.extend(strings(&row["hidden"]));
                            cleaned.push(record);
                        }
                        if finish_intent {
                            intents.remove(&id);
                            finished.push(id.clone());
                        }
                    }
                    cursors.insert(id, plan.cursor);
                }
            }
            assert_eq!(
                json!({"profiles":cursors.iter().map(|(id,c)|(id,project(c))).collect::<BTreeMap<_,_>>(),
                "delete_calls":calls,"cleaned":cleaned,"finished":finished,"present":present,"intents":intents,
                "unreadable":unreadable}),
                *expected,
                "{} at {step}",
                row["name"]
            );
        }
    }
}

#[test]
fn unknown_native_outcome_never_spends_a_refusal_or_becomes_success_by_elapsed_time() {
    let c = Cursor {
        id: Some("server".into()),
        version: 2,
        defer_rounds: 2,
        first_deferred: Some(1),
        ..Cursor::default()
    };
    let p = policy::native_result(c.clone(), NativeResult::Unknown, 9_000_000).unwrap();
    assert_eq!(p.action, Action::Defer);
    assert_eq!(p.cursor.defer_rounds, 2);
    assert_eq!(p.cursor.first_deferred, Some(1));
    assert!(p.cursor.deleted.is_none());
    let refused = policy::native_result(c, NativeResult::NotDeleted, 9_000_000).unwrap();
    assert_eq!(refused.action, Action::Undelete);
}

#[test]
fn invalid_versions_and_exhausted_counters_refuse_without_saturating_into_success() {
    assert!(
        policy::tombstone(
            Cursor::default(),
            "s",
            -1,
            Local::Unmapped,
            LocalIntent::None,
            0
        )
        .is_err()
    );
    assert!(
        policy::native_result(
            Cursor {
                defer_rounds: u64::MAX,
                ..Cursor::default()
            },
            NativeResult::NotDeleted,
            0
        )
        .is_err()
    );
    let c = Cursor {
        first_deferred: Some(i64::MAX),
        ..Cursor::default()
    };
    let p = policy::tombstone(
        c,
        "s",
        1,
        Local::Present(Blockers {
            importing: true,
            ..Blockers::default()
        }),
        LocalIntent::None,
        0,
    )
    .unwrap();
    assert_eq!(p.action, Action::Defer);
}

#[test]
fn pinned_live_arrivals_respect_local_intent_deferred_tombstone_and_new_incarnation_boundaries() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../compatibility/profile-live-deletion.json"
    ))
    .unwrap();
    assert_eq!(fixture["traces"].as_array().unwrap().len(), 22);
    for row in fixture["traces"].as_array().unwrap() {
        let plan = policy::live(
            cursor(&row["cursor"]),
            row["incoming_id"].as_str().unwrap(),
            row["incoming_version"].as_i64().unwrap(),
            yes(row, "intent"),
        )
        .unwrap();
        let expected = &row["observation"];
        assert_eq!(project(&plan.cursor), expected["cursor"], "{}", row["name"]);
        assert_eq!(
            matches!(
                plan.action,
                policy::LiveAction::Merge | policy::LiveAction::NewIncarnation
            ),
            yes(expected, "merge"),
            "{}",
            row["name"]
        );
        let dropped = plan.action == policy::LiveAction::NewIncarnation
            && yes(row, "mapped")
            && yes(row, "enumerated")
            && !yes(row, "present");
        assert_eq!(
            expected["dropped"],
            if dropped { json!(["local"]) } else { json!([]) },
            "{}",
            row["name"]
        );
        assert_eq!(
            expected["unreadable"],
            if plan.action == policy::LiveAction::LocalDeletion {
                json!([])
            } else {
                json!(["p"])
            },
            "{}",
            row["name"]
        );
    }
}
