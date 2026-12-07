use phi_core::sync::space_deletion::{self as policy, Cursor, HideResult, Local, Tombstone};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

fn cursor(v: &Value) -> Cursor {
    Cursor {
        id: v["id"].as_str().map(str::to_owned),
        version: v["version"].as_i64().unwrap_or(0),
        server: v["server"].as_str().map(|s| s.as_bytes().to_vec()),
        reconciled: v["reconciled"].as_str().map(|s| s.as_bytes().to_vec()),
        pending_apply: v["pending_apply"].as_str().map(|s| s.as_bytes().to_vec()),
        pending_projection: v["pending_projection"]
            .as_str()
            .map(|s| s.as_bytes().to_vec()),
        held_global: v["held_global"].as_str().map(str::to_owned),
        held_local: v["held_local"].as_str().map(str::to_owned),
        pending_delete: v["pending_delete"].as_bool().unwrap_or(false),
        pending_tombstone: v["pending_tombstone"].as_bool().unwrap_or(false),
        delete_rejections: v["delete_rejections"].as_u64().unwrap_or(0),
        hidden: v["hidden"].as_bool().unwrap_or(false),
        deleted: v["deleted"].as_i64(),
        purged: v["purged"].as_i64(),
        refused: v["refused"].as_i64(),
    }
}
fn list(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect()
}
#[test]
fn space_deletion_matches_all_frozen_native_schedules() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../../compatibility/space-deletion.json")).unwrap();
    assert_eq!(fixture["cases"].as_array().unwrap().len(), 39);
    compare(&fixture);
}
#[test]
fn space_deletion_preserves_late_exact_receipts_without_revoking_delete_wins() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../compatibility/space-delete-receipts.json"
    ))
    .unwrap();
    assert_eq!(fixture["cases"].as_array().unwrap().len(), 8);
    compare(&fixture);
}
fn compare(fixture: &Value) {
    for row in fixture["cases"].as_array().unwrap() {
        let mut cursors: BTreeMap<String, Cursor> = row["cursors"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), cursor(v)))
            .collect();
        let mut mappings: BTreeMap<String, String> =
            serde_json::from_value(row["mappings"].clone()).unwrap();
        let mut live = list(&row["live"]);
        let (mut hidden, mut purged, mut dropped) = (vec![], vec![], vec![]);
        let mut applied = 0;
        let mut writes = 0;
        let identity = row["identity"].as_str().unwrap();
        for (step, expected) in row["steps"]
            .as_array()
            .unwrap()
            .iter()
            .zip(row["observations"].as_array().unwrap())
        {
            let now = step["now"].as_i64().unwrap();
            if step["live"].is_array() {
                live = list(&step["live"])
            }
            let mut recorded = false;
            let (mut conflicts, mut tombstoned) = (vec![], vec![]);
            match step["action"].as_str().unwrap() {
                "tombstone" if step["stopped"].as_bool() != Some(true) => {
                    let mut work: Vec<_> = step["arrivals"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .map(|v| {
                                    (
                                        v["uuid"].as_str().unwrap().to_owned(),
                                        v["id"].as_str().unwrap().to_owned(),
                                        v["version"].as_i64().unwrap(),
                                    )
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    for (id, c) in &cursors {
                        if c.pending_tombstone && !work.iter().any(|(other, _, _)| other == id) {
                            work.push((id.clone(), c.id.clone().unwrap_or_default(), c.version));
                        }
                    }
                    for (id, server, version) in work {
                        let old = cursors.get(&id).cloned().unwrap_or_default();
                        let gone: BTreeSet<_> = cursors
                            .iter()
                            .filter(|(_, c)| c.hidden || c.deleted.is_some())
                            .filter_map(|(id, _)| mappings.get(id))
                            .collect();
                        let current: BTreeSet<_> =
                            live.iter().filter(|id| !gone.contains(id)).collect();
                        let local = match mappings.get(&id) {
                            None => Local::Unmapped,
                            Some(local) => Local::Present {
                                importing: step["importing"]
                                    .as_array()
                                    .is_some_and(|a| a.iter().any(|v| v == local)),
                                last_default: id == "default-space"
                                    && current == BTreeSet::from([local]),
                            },
                        };
                        let incoming = Tombstone {
                            id: server,
                            version,
                        };
                        let plan = policy::tombstone(old, &incoming, local, now).unwrap();
                        if plan.action == policy::Action::Ignore {
                            continue;
                        }
                        let next = if plan.action == policy::Action::Hide {
                            hidden.push(mappings[&id].clone());
                            policy::finish_hide(
                                plan.cursor,
                                &incoming,
                                if step["hide_ok"].as_bool() == Some(false) {
                                    HideResult::NotHidden
                                } else {
                                    HideResult::Hidden
                                },
                                now,
                            )
                            .unwrap()
                        } else {
                            plan
                        };
                        if next.action == policy::Action::Finalize {
                            applied += 1
                        }
                        cursors.insert(id, next.cursor);
                    }
                }
                "local" => {
                    if let Some(c) = cursors.get_mut(identity) {
                        recorded = policy::record_local(c).unwrap()
                    }
                }
                "commit" => {
                    let c = cursors.remove(identity).unwrap_or_default();
                    let outcome = match step["outcome"].as_str().unwrap() {
                        "accepted" => policy::Commit::Accepted {
                            id: step["id"].as_str().unwrap_or("ack").into(),
                            version: step["version"].as_i64().unwrap_or(9),
                        },
                        "conflict" => policy::Commit::Conflict,
                        "invalid" => policy::Commit::Invalid,
                        _ => policy::Commit::Rejected,
                    };
                    if outcome == policy::Commit::Conflict {
                        conflicts.push(identity.to_owned())
                    }
                    let plan = policy::commit(
                        c,
                        outcome,
                        step["deleted"].as_bool() != Some(false),
                        step["body"].as_str().map(|s| s.as_bytes().to_vec()),
                        now,
                    )
                    .unwrap();
                    if plan.tombstoned {
                        tombstoned.push(identity.to_owned())
                    }
                    cursors.insert(identity.to_owned(), plan.cursor);
                }
                "sweep" => {
                    let mut expired = BTreeSet::new();
                    for (id, c) in &mut cursors {
                        if let Some(next) = policy::purge(c.clone(), now).unwrap() {
                            *c = next;
                            expired.insert(id.clone());
                        }
                    }
                    if !expired.is_empty() {
                        writes += 1
                    }
                    let previously: BTreeSet<_> = cursors
                        .iter()
                        .filter(|(id, c)| c.purged.is_some() && !expired.contains(*id))
                        .map(|(id, _)| id.clone())
                        .collect();
                    let cascade = policy::retention_cascade(
                        &expired,
                        &previously,
                        &mappings.keys().cloned().collect(),
                    );
                    for id in cascade {
                        if step["stopped"].as_bool() == Some(true) {
                            break;
                        }
                        let Some(local) = mappings.get(&id).cloned() else {
                            continue;
                        };
                        if !expired.contains(&id)
                            && !policy::retry_cascade(
                                &cursors[&id],
                                row["created"][&local].as_i64(),
                            )
                            .unwrap()
                        {
                            continue;
                        }
                        purged.push(local.clone());
                        if step["purge_ok"].as_bool() != Some(false) {
                            mappings.remove(&id);
                            dropped.push(local);
                        }
                    }
                }
                "tombstone" => {}
                _ => panic!("unknown action"),
            }
            let want: BTreeMap<_, _> = expected["cursors"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), cursor(v)))
                .collect();
            assert_eq!(cursors, want, "{} {step}", row["name"]);
            assert_eq!(
                serde_json::to_value(&mappings).unwrap(),
                expected["mappings"],
                "{}",
                row["name"]
            );
            assert_eq!(hidden, list(&expected["hidden"]), "{}", row["name"]);
            assert_eq!(purged, list(&expected["purged"]), "{}", row["name"]);
            assert_eq!(dropped, list(&expected["dropped"]), "{}", row["name"]);
            assert_eq!(recorded, expected["recorded"].as_bool().unwrap());
            assert_eq!(applied, expected["applied"].as_i64().unwrap());
            assert_eq!(writes, expected["writes"].as_i64().unwrap());
            assert_eq!(conflicts, list(&expected["conflicts"]));
            assert_eq!(tombstoned, list(&expected["tombstoned"]));
        }
    }
}

#[test]
fn uncertain_hide_never_finalizes_and_invalid_inputs_do_not_produce_actions() {
    let old = Cursor {
        id: Some("server".into()),
        version: 1,
        pending_projection: Some(vec![1]),
        ..Default::default()
    };
    let incoming = Tombstone {
        id: "server".into(),
        version: 2,
    };
    let unobserved = policy::tombstone(old.clone(), &incoming, Local::Unobserved, 100).unwrap();
    assert_eq!(unobserved.action, policy::Action::Defer);
    assert_eq!(
        unobserved.cursor,
        Cursor {
            pending_tombstone: true,
            ..old.clone()
        }
    );
    for outcome in [HideResult::Unknown, HideResult::NotHidden] {
        let next = policy::finish_hide(old.clone(), &incoming, outcome, 100).unwrap();
        assert_eq!(next.action, policy::Action::Defer);
        assert_eq!(
            next.cursor,
            Cursor {
                pending_tombstone: true,
                ..old.clone()
            }
        );
    }
    assert_eq!(
        policy::tombstone(old.clone(), &incoming, Local::Unmapped, -1),
        Err(policy::Error::InvalidInput)
    );
    assert_eq!(
        policy::purge(
            Cursor {
                deleted: Some(i64::MAX),
                ..Default::default()
            },
            0
        )
        .unwrap(),
        None
    );
    assert!(
        policy::purge(
            Cursor {
                deleted: Some(0),
                ..Default::default()
            },
            i64::MAX
        )
        .unwrap()
        .is_some()
    );
    let exhausted = Cursor {
        delete_rejections: u64::MAX,
        pending_delete: true,
        ..old
    };
    assert_eq!(
        policy::commit(exhausted, policy::Commit::Invalid, true, None, 100),
        Err(policy::Error::Exhausted)
    );
}
