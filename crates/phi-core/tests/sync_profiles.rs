use phi_core::{
    ids::{LocalProfileId, ProfileUuid},
    pairing::profiles::{Local, Remote},
    sync::profiles::{Candidate, Discovery, Error, Locals, SCAN_MILLIS, Target, Work},
    text::content_equal,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use unicode_normalization::UnicodeNormalization;

fn local(s: &str) -> LocalProfileId {
    LocalProfileId::new(s.into()).unwrap()
}
fn remote(s: &str) -> ProfileUuid {
    ProfileUuid::new(s.into()).unwrap()
}
fn native(s: &str, name: &str) -> Local {
    Local {
        id: local(s),
        name: name.into(),
        is_default: s == "Default",
    }
}
fn snapshot(row: &Value) -> Locals {
    Locals {
        assignable: row["locals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| native(r["id"].as_str().unwrap(), r["name"].as_str().unwrap()))
            .collect(),
        mappings: row["mappings"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(l, r)| (local(l), remote(r.as_str().unwrap())))
            .collect(),
        pending: row["pending"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(r, l)| (remote(r), local(l.as_str().unwrap())))
            .collect(),
    }
}
fn ids(row: &Value, key: &str) -> BTreeSet<String> {
    row[key]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap().into())
        .collect()
}
fn open(row: &Value) -> Remote {
    Remote {
        id: remote(row["id"].as_str().unwrap()),
        name: row["name"].as_str().map(String::from),
        is_default: row["default"].as_bool(),
    }
}

// Test-only native primitive adapter using the independently frozen Foundation
// scalar mappings. Production policy never supplies or approximates this table.
fn folded(s: &str, folds: &BTreeMap<char, String>) -> String {
    s.chars()
        .flat_map(|c| {
            folds
                .get(&c)
                .cloned()
                .unwrap_or_else(|| c.to_string())
                .chars()
                .collect::<Vec<_>>()
        })
        .collect::<String>()
        .nfd()
        .collect()
}
fn next_candidate(scan: &mut Discovery, now: u64) -> Candidate {
    match scan.next(now).unwrap() {
        Work::Compare(c) => c,
        other => panic!("{other:?}"),
    }
}

#[test]
fn frozen_native_discovery_order_default_policy_and_claim_limits() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../../compatibility/runtime-profiles.json")).unwrap();
    let names: Value =
        serde_json::from_str(include_str!("../../../compatibility/profile-names.json")).unwrap();
    let folds: BTreeMap<_, _> = names["mappings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                char::from_u32(r["scalar"].as_u64().unwrap() as u32).unwrap(),
                r["folded"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let mut checked = 0;
    for row in fixture["cases"].as_array().unwrap() {
        if row["retired"] == true
            || row["paired"] == false
            || row["drained"] == false
            || row["list_failure"] == true
        {
            continue;
        }
        // Both completion orders must lead to the same native claim sequence.
        for reversed in [false, true] {
            let mut locals = snapshot(row);
            let registry = ids(row, "registry");
            let live = ids(row, "live");
            let live_names = live
                .iter()
                .map(|id| {
                    (
                        remote(id),
                        row["names"][id].as_str().unwrap_or("").to_owned(),
                    )
                })
                .collect();
            let mut scan = Discovery::new(
                registry.iter().map(|s| remote(s)).collect(),
                live_names,
                &locals,
                0,
            )
            .unwrap();
            let remotes: BTreeMap<_, _> = row["remotes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| (r["id"].as_str().unwrap().to_owned(), open(r)))
                .collect();
            let read_errors = ids(row, "read_failures");
            let adopt_errors = ids(row, "adopt_failures");
            let delayed = ids(row, "delayed");
            let mut now = 0;
            let mut pending = Vec::new();
            let mut late = Vec::new();
            let mut reads = Vec::new();
            let mut readable = Vec::new();
            let mut unreadable = Vec::new();
            let mut creates = Vec::new();
            let mut adopts = Vec::new();
            let mut conflicts = Vec::new();
            let mut failures = 0;
            let mut created = 0;
            let mut occupied: Vec<String> = locals
                .assignable
                .iter()
                .map(|l| l.name.clone())
                .chain(
                    row["reserved_names"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| v.as_str().unwrap().to_owned()),
                )
                .collect();
            loop {
                match scan.next(now).unwrap() {
                    Work::Read(read) => {
                        reads.push(read.profile().as_str().to_owned());
                        pending.push(read);
                        assert!(pending.len() <= 3);
                    }
                    Work::Wait(_) => {
                        let index = if reversed {
                            pending
                                .iter()
                                .rposition(|r| !delayed.contains(r.profile().as_str()))
                        } else {
                            pending
                                .iter()
                                .position(|r| !delayed.contains(r.profile().as_str()))
                        };
                        if let Some(index) = index {
                            let read = pending.remove(index);
                            let id = read.profile().as_str().to_owned();
                            if read_errors.contains(&id) {
                                failures += 1;
                                scan.finish_read(read, now, None).unwrap();
                            } else {
                                let r = remotes[&id].clone();
                                if r.name.is_some() {
                                    readable.push(id)
                                } else {
                                    unreadable.push(id)
                                };
                                scan.finish_read(read, now, Some(r)).unwrap();
                            }
                        } else {
                            assert!(!pending.is_empty());
                            late.append(&mut pending);
                            now = SCAN_MILLIS;
                        }
                    }
                    Work::Compare(candidate) => {
                        let id = candidate.remote().id.as_str().to_owned();
                        if candidate.remote().is_default == Some(true)
                            && !locals.assignable.iter().any(|l| {
                                l.is_default
                                    && !locals
                                        .mappings
                                        .get(&l.id)
                                        .is_some_and(|r| registry.contains(r.as_str()))
                            })
                        {
                            conflicts.push(id.clone())
                        }
                        let query = scan.comparisons(&candidate, locals.clone()).unwrap();
                        let same: Vec<_> = query
                            .locals()
                            .iter()
                            .map(|l| folded(&l.name, &folds) == folded(query.name(), &folds))
                            .collect();
                        let target = scan.select(&candidate, &query, &same).unwrap();
                        // The native reusablePendingProfile drops stale hints, but
                        // the durable owner will retain their historical receipts.
                        if locals.pending.get(&remote(&id)).is_some_and(|l| {
                            !locals.assignable.iter().any(|n| &n.id == l)
                                || locals.mappings.contains_key(l)
                        }) {
                            locals.pending.remove(&remote(&id));
                        }
                        let (selected, is_default) = match target {
                            Target::Adopt { local, is_default } => (local, is_default),
                            Target::ReuseCreated(local) => (local, false),
                            Target::Create => {
                                let raw = candidate.name();
                                let base = if raw.trim().is_empty() {
                                    "Profile"
                                } else {
                                    raw
                                };
                                let mut name = base.to_owned();
                                let mut suffix = 2;
                                while occupied.iter().any(|n| content_equal(n, &name)) {
                                    name = format!("{base} ({suffix})");
                                    suffix += 1;
                                }
                                creates.push(name.clone());
                                occupied.push(name.clone());
                                let l = local(&format!("new-{}", creates.len()));
                                locals.assignable.push(native(l.as_str(), &name));
                                locals.pending.insert(remote(&id), l.clone());
                                (l, false)
                            }
                        };
                        adopts.push(json!([
                            id,
                            selected.as_str(),
                            if is_default { "default" } else { "ordinary" }
                        ]));
                        if adopt_errors.contains(&id) {
                            failures += 1;
                        } else {
                            created += 1;
                            locals.mappings.insert(selected, remote(&id));
                            locals.pending.remove(&remote(&id));
                        }
                        scan.finish_claim(candidate).unwrap();
                    }
                    Work::Done => break,
                }
            }
            for read in late {
                assert_eq!(scan.finish_read(read, now, None), Err(Error::Stale));
            }
            reads.sort();
            readable.sort();
            unreadable.sort();
            conflicts.sort();
            let mappings: BTreeMap<_, _> = locals
                .mappings
                .iter()
                .map(|(l, r)| (l.as_str(), r.as_str()))
                .collect();
            let pending: BTreeMap<_, _> = locals
                .pending
                .iter()
                .map(|(r, l)| (r.as_str(), l.as_str()))
                .collect();
            let actual = json!({"reads":reads,"readable":readable,"unreadable":unreadable,"creates":creates,"adopts":adopts,"mappings":mappings,"pending":pending,"default_conflicts":conflicts,"created":created,"failures":failures});
            for (key, value) in actual.as_object().unwrap() {
                assert_eq!(
                    value, &row["result"][key],
                    "case {} / {key} / reversed={reversed}",
                    row["case"]
                );
            }
            assert!(scan.attempts() <= 3);
        }
        checked += 1;
    }
    assert_eq!(checked, 26);
}

fn simple() -> (Discovery, Locals) {
    let locals = Locals {
        assignable: vec![native("Default", "Home")],
        mappings: BTreeMap::new(),
        pending: BTreeMap::new(),
    };
    (
        Discovery::new(
            vec![remote("a"), remote("b")],
            BTreeMap::from([(remote("a"), "Home".into()), (remote("b"), "Work".into())]),
            &locals,
            100,
        )
        .unwrap(),
        locals,
    )
}
fn read(scan: &mut Discovery, now: u64) -> phi_core::sync::profiles::Read {
    match scan.next(now).unwrap() {
        Work::Read(r) => r,
        other => panic!("{other:?}"),
    }
}
fn response(id: &str) -> Remote {
    Remote {
        id: remote(id),
        name: Some(id.into()),
        is_default: None,
    }
}

#[test]
fn foreign_callbacks_stale_comparisons_and_regressed_clocks_never_advance_a_claim() {
    let (mut scan, locals) = simple();
    let (mut other, _) = simple();
    let foreign = read(&mut other, 100);
    assert_eq!(scan.finish_read(foreign, u64::MAX, None), Err(Error::Stale));
    assert!(matches!(scan.next(99), Err(Error::ClockRegressed)));
    let a = read(&mut scan, 100);
    let b = read(&mut scan, 100);
    scan.finish_read(b, 101, Some(response("b"))).unwrap();
    scan.finish_read(a, 102, Some(response("a"))).unwrap();
    let candidate = next_candidate(&mut scan, 102);
    let query = scan.comparisons(&candidate, locals.clone()).unwrap();
    assert_eq!(
        scan.select(&candidate, &query, &[]),
        Err(Error::InvalidEvidence)
    );
    assert!(matches!(scan.next(102).unwrap(), Work::Wait(None)));
    let mut changed = locals.clone();
    changed.assignable[0].name = "Changed".into();
    assert_eq!(query.revalidate(&changed), Err(Error::Stale));
    query.revalidate(&locals).unwrap();
    assert_eq!(
        scan.select(&candidate, &query, &[true]).unwrap(),
        Target::Adopt {
            local: local("Default"),
            is_default: true
        }
    );
    scan.finish_claim(candidate).unwrap();
    let next = next_candidate(&mut scan, 102);
    assert_eq!(scan.select(&next, &query, &[true]), Err(Error::Stale));
    let mut claimed = locals;
    claimed.mappings.insert(local("new"), remote("b"));
    assert!(matches!(
        scan.comparisons(&next, claimed),
        Err(Error::Stale)
    ));
}

#[test]
fn deadline_fences_reads_but_a_completed_scan_is_not_later_reclassified_as_incomplete() {
    for completed in [false, true] {
        let (mut scan, locals) = simple();
        let a = read(&mut scan, 100);
        let b = read(&mut scan, 100);
        scan.finish_read(a, 101, Some(response("a"))).unwrap();
        let late = if completed {
            scan.finish_read(b, 102, None).unwrap();
            None
        } else {
            Some(b)
        };
        // Error makes it incomplete in either schedule, preserving the Default.
        let candidate = next_candidate(&mut scan, 100 + SCAN_MILLIS);
        let query = scan.comparisons(&candidate, locals).unwrap();
        assert_eq!(
            scan.select(&candidate, &query, &[true]).unwrap(),
            Target::Create
        );
        if let Some(b) = late {
            assert_eq!(
                scan.finish_read(b, 100 + SCAN_MILLIS, Some(response("b"))),
                Err(Error::Stale)
            );
        }
    }
    let (mut scan, locals) = simple();
    let a = read(&mut scan, 100);
    let b = read(&mut scan, 100);
    scan.finish_read(a, 101, Some(response("a"))).unwrap();
    scan.finish_read(
        b,
        102,
        Some(Remote {
            id: remote("b"),
            name: None,
            is_default: None,
        }),
    )
    .unwrap();
    let candidate = next_candidate(&mut scan, 100 + SCAN_MILLIS);
    let query = scan.comparisons(&candidate, locals).unwrap();
    assert_eq!(
        scan.select(&candidate, &query, &[true]).unwrap(),
        Target::Adopt {
            local: local("Default"),
            is_default: true
        }
    );
}

#[test]
fn aliases_duplicate_owners_and_wrong_read_id_are_refused() {
    let (_, mut locals) = simple();
    assert!(matches!(
        Discovery::new(
            vec![remote("é"), remote("e\u{301}")],
            BTreeMap::new(),
            &locals,
            0
        ),
        Err(Error::AmbiguousIdentity)
    ));
    assert!(matches!(
        Discovery::new(vec![remote("a"), remote("a")], BTreeMap::new(), &locals, 0),
        Err(Error::InvalidSnapshot)
    ));
    locals.mappings.insert(local("one"), remote("a"));
    locals.mappings.insert(local("two"), remote("a"));
    assert!(matches!(
        Discovery::new(vec![], BTreeMap::new(), &locals, 0),
        Err(Error::InvalidSnapshot)
    ));
    let (mut scan, _) = simple();
    let a = read(&mut scan, 100);
    assert_eq!(
        scan.finish_read(a, 100, Some(response("wrong"))),
        Err(Error::InvalidEvidence)
    );
    assert_eq!(scan.attempts(), 0);
}
