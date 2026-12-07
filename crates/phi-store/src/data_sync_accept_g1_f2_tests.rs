//! G1-F2 owner policy (2026-10-30): when two devices convert the same Pins to
//! the same new scope, the second device associates every arrival at its own
//! ordinal-zero identity automatically. No repair case or prompt is created.
use super::replica_harness::{self as replica, Operations, Service};
use super::*;
use crate::data::pin_scope::follower::{Progress, Trigger};
use phi_core::{
    pins::{
        self, Scope,
        scope::{ApplyScope, ChangeScope},
    },
    wire::{EntityKind, PhiEntity, PinOwner, value},
};

fn command(store: &mut Store<'_, '_>, ops: &mut Operations, command: Command) -> Outcome {
    let request = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command,
    };
    store.execute_at(store.token(), &request, date()).unwrap()
}
/// The shared `replica::round` at page size 25. A Pin section held for its
/// Settings dependency (the new scope register must be accepted first) ends
/// the round; the next round (after the Settings ACK) resumes it.
fn round(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
) -> usize {
    replica::round(store, private, server, ops, 25)
}
/// The shared strict two-replica settle (G3-F2) at page size 25.
fn settle(
    a: &mut Store<'_, '_>,
    ka: &DevicePrivateKey,
    b: &mut Store<'_, '_>,
    kb: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
) {
    replica::settle(a, ka, b, kb, server, ops, 25)
}
fn repairs(store: &Store<'_, '_>) -> (i64, i64) {
    store
        .db
        .query_row(
            "SELECT (SELECT count(*) FROM pin_identity_repairs),(SELECT count(*) FROM lifecycle_journals WHERE kind=35)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}
/// Live claimed Pin identities and their server payloads, for one wire owner.
fn live(store: &Store<'_, '_>) -> Vec<(Vec<u8>, Vec<u8>)> {
    store
        .db
        .prepare("SELECT identity,server_payload FROM entity_cursors WHERE kind=4 AND local_claim IS NOT NULL ORDER BY identity")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn decoded(raw: &[u8]) -> wire::PinTabEntity {
    let Some(EntityKind::PinTab(pin)) = PhiEntity::decode(raw).unwrap().kind else {
        panic!("Pin")
    };
    pin
}
/// Kind-32 page-match completion formats (2 = named ordinal-zero page match).
fn page_matches(store: &Store<'_, '_>) -> Vec<i64> {
    store
        .db
        .prepare("SELECT format_version FROM lifecycle_journals WHERE kind=32")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn scope_formats(store: &Store<'_, '_>) -> Vec<i64> {
    store
        .db
        .prepare(
            "SELECT format_version FROM lifecycle_journals WHERE kind=31 ORDER BY format_version",
        )
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn accept_g1_f2_two_devices_converting_the_same_pins_converge_without_repair() {
    // `concurrent`: both devices convert before either receives the other's
    // converted Pins; they meet only at the page owner and the commit path.
    for (first_is_a, edit, concurrent) in [
        (true, false, false),
        (false, false, false),
        (true, true, false),
        (false, true, false),
        (true, false, true),
        (false, true, true),
        (true, true, true),
    ] {
        let fa = Fixture::new_replica("account", [93; 16]);
        let fb = Fixture::new_replica("account", [94; 16]);
        for f in [&fa, &fb] {
            let db = f.connection();
            db.execute_batch(
                "DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'",
            )
            .unwrap();
            fixture_pin_scope(&db, 0).unwrap();
            db.execute(
                "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
                [],
            )
            .unwrap();
        }
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let ka = replica::initialize(&mut a, 131);
        let kb = replica::initialize(&mut b, 132);
        let mut server = Service::default();
        server.seed_profile(&a);
        let mut ops = Operations::default();
        let Outcome::Created { .. } = command(
            &mut a,
            &mut ops,
            Command::CreatePins(pins::Create {
                owner: pins::Owner::App,
                scope_generation: phi_core::ids::Generation::new(0).unwrap(),
                entries: (0..2)
                    .map(|n| pins::NewPin {
                        panes: Vec::new(),
                        title: format!("shared pin {n}"),
                        url: phi_core::bookmarks::creation::UrlInput::Serialized(format!(
                            "https://fan-in.test/{n}"
                        )),
                        partner: None,
                        layout: None,
                    })
                    .collect(),
                index: Some(0),
            }),
        ) else {
            panic!()
        };
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops);
        let app = live(&a);
        assert_eq!(app.len(), 2);
        assert_eq!(app, live(&b));
        let (first, kf, second, ks) = if first_is_a {
            (&mut a, &ka, &mut b, &kb)
        } else {
            (&mut b, &kb, &mut a, &ka)
        };
        // The second device edits one Pin offline, before it learns the scope.
        let edited = if edit {
            let lineage = decoded(&app[0].1).pin_uuid;
            let row: String = second
                .db
                .query_row(
                    "SELECT local_id FROM tab_rows WHERE row_kind=3 AND pin_lineage=?",
                    [lineage.as_bytes()],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(matches!(
                command(
                    second,
                    &mut ops,
                    Command::EditPin(pins::Edit {
                        id: LocalTabId::new(row).unwrap(),
                        owner: pins::Owner::App,
                        scope_generation: phi_core::ids::Generation::new(0).unwrap(),
                        title: Some("later offline title".into()),
                        url: None,
                    }),
                ),
                Outcome::Changed(_)
            ));
            Some(lineage)
        } else {
            None
        };
        // First device chooses Profile scope, converts and publishes.
        let state = first.inspect_pin_scope(first.token()).unwrap().unwrap();
        let choice = Request {
            store: first.token.store,
            operation: ops.next(),
            expected_revision: None,
            command: Command::ChangePinScope(ChangeScope {
                source: state.actual,
                target: Scope::Profile,
                generation: state.generation,
                preferred_profile: None,
                preferred_space: None,
            }),
        };
        let requested = first.execute_at(first.token(), &choice, date()).unwrap();
        assert!(matches!(requested, Outcome::PinScopeRequested { .. }));
        let apply = Request {
            store: first.token.store,
            operation: ops.next(),
            expected_revision: None,
            command: Command::ApplyPinScope(ApplyScope {
                transition: choice.operation,
                desired_revision: requested.revision(),
            }),
        };
        let pins_on_server = |server: &Service| {
            server
                .rows
                .values()
                .filter(|r| r.kind == phi_core::wire::commits::Kind::Pin)
                .count()
        };
        assert!(matches!(
            first.execute_at(first.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        if concurrent {
            // One round publishes only the scope register: the converted Pins
            // wait for its ACK (Blocked(Dependency) ends the round).
            round(first, kf, &mut server, &mut ops);
            assert_eq!(pins_on_server(&server), 2, "no converted Pin published yet");
        } else {
            for _ in 0..3 {
                round(first, kf, &mut server, &mut ops);
            }
        }
        // Second device pulls the decision and the first device's Pins without
        // publishing its own offline edit, then follows the pending scope.
        let h = replica::pull(second, ks, &server, 25);
        drop(h);
        assert!(
            second
                .inspect_pin_scope(second.token())
                .unwrap()
                .unwrap()
                .pending
                .is_some(),
            "first_is_a={first_is_a} edit={edit} concurrent={concurrent}: second device must see the pending scope"
        );
        let progress = second
            .follow_pin_scope_at(second.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        assert!(
            matches!(progress, Progress::Applied { .. }),
            "first_is_a={first_is_a} edit={edit} concurrent={concurrent}: {progress:?}"
        );
        if concurrent {
            assert_ne!(scope_formats(second), vec![20], "converted without input");
            assert_eq!(scope_formats(first).len(), 1);
            assert_eq!(pins_on_server(&server), 2, "neither saw the other's Pins");
        } else {
            assert_eq!(scope_formats(second), vec![20], "named ordinal-zero match");
        }
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops);
        for store in [&a, &b] {
            assert_eq!(
                repairs(store),
                (0, 0),
                "first_is_a={first_is_a} edit={edit} concurrent={concurrent}"
            );
        }
        // Concurrent conversions meet at the page owner: every automatic page
        // match there is a named ordinal-zero match (kind-32 format 2).
        let matches = [page_matches(&a), page_matches(&b)].concat();
        if concurrent {
            assert!(
                !matches.is_empty() && matches.iter().all(|f| *f == 2),
                "first_is_a={first_is_a} edit={edit}: {matches:?}"
            );
        } else {
            assert!(matches.is_empty(), "{matches:?}");
        }
        let actual = live(&a);
        assert_eq!(
            actual,
            live(&b),
            "first_is_a={first_is_a} edit={edit} concurrent={concurrent}"
        );
        let profile: Vec<_> = actual
            .iter()
            .map(|(_, raw)| decoded(raw))
            .filter(|pin| matches!(pin.owner, PinOwner::Profile(_)))
            .collect();
        assert_eq!(profile.len(), 2, "one live Profile identity per Pin");
        let lineages: std::collections::BTreeSet<_> =
            profile.iter().map(|p| p.pin_uuid.clone()).collect();
        assert_eq!(
            lineages,
            app.iter().map(|(_, raw)| decoded(raw).pin_uuid).collect(),
            "converted Pins keep their creation lineage (ordinal zero)"
        );
        for pin in &profile {
            let expected = match &edited {
                Some(lineage) if *lineage == pin.pin_uuid => "later offline title".to_owned(),
                _ => {
                    let n = app
                        .iter()
                        .map(|(_, raw)| decoded(raw))
                        .find(|old| old.pin_uuid == pin.pin_uuid)
                        .unwrap();
                    value(&n.title).str().to_owned()
                }
            };
            assert_eq!(
                value(&pin.title).str(),
                expected,
                "rule (a) merge keeps the later title"
            );
        }
        for store in [&a, &b] {
            let rows: i64 = store
                .db
                .query_row(
                    "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1 AND pin_dormant=0",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(rows, 2, "no duplicate Profile Pins");
        }
        drop(a);
        drop(b);
        let a = Store::open(&mut ca, &fa.path).unwrap();
        let b = Store::open(&mut cb, &fb.path).unwrap();
        assert_eq!(live(&a), live(&b));
    }
}

/// Rule (a) crash/replay: the second device holds only published sources (one
/// candidate per lineage). Its automatic ordinal-zero conversion is atomic
/// across a real process exit before and after COMMIT, and replays and reopens
/// to the identical result. Parallel to the rule (b) witness in
/// `data_sync_accept_g1_tests.rs`.
#[test]
fn accept_g1_f2_rule_a_match_survives_process_exit_and_replays_identically() {
    for phase in ["uncommitted", "committed"] {
        let fa = Fixture::new_replica("account", [95; 16]);
        let fb = Fixture::new_replica("account", [96; 16]);
        for f in [&fa, &fb] {
            let db = f.connection();
            db.execute_batch(
                "DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'",
            )
            .unwrap();
            fixture_pin_scope(&db, 0).unwrap();
            db.execute(
                "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
                [],
            )
            .unwrap();
        }
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let ka = replica::initialize(&mut a, 141);
        let mut server = Service::default();
        server.seed_profile(&a);
        let mut ops = Operations::default();
        let (apply, before) = {
            let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
            let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
            let mut b = Store::open(&mut cb, &fb.path).unwrap();
            let kb = replica::initialize(&mut b, 142);
            let Outcome::Created { .. } = command(
                &mut a,
                &mut ops,
                Command::CreatePins(pins::Create {
                    owner: pins::Owner::App,
                    scope_generation: phi_core::ids::Generation::new(0).unwrap(),
                    entries: (0..2)
                        .map(|n| pins::NewPin {
                            panes: Vec::new(),
                            title: format!("crash pin {n}"),
                            url: phi_core::bookmarks::creation::UrlInput::Serialized(format!(
                                "https://fan-in.test/crash/{n}"
                            )),
                            partner: None,
                            layout: None,
                        })
                        .collect(),
                    index: Some(0),
                }),
            ) else {
                panic!()
            };
            settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops);
            let state = a.inspect_pin_scope(a.token()).unwrap().unwrap();
            let choice = Request {
                store: a.token.store,
                operation: ops.next(),
                expected_revision: None,
                command: Command::ChangePinScope(ChangeScope {
                    source: state.actual,
                    target: Scope::Profile,
                    generation: state.generation,
                    preferred_profile: None,
                    preferred_space: None,
                }),
            };
            let requested = a.execute_at(a.token(), &choice, date()).unwrap();
            let convert = Request {
                store: a.token.store,
                operation: ops.next(),
                expected_revision: None,
                command: Command::ApplyPinScope(ApplyScope {
                    transition: choice.operation,
                    desired_revision: requested.revision(),
                }),
            };
            assert!(matches!(
                a.execute_at(a.token(), &convert, date()).unwrap(),
                Outcome::Changed(_)
            ));
            for _ in 0..3 {
                round(&mut a, &ka, &mut server, &mut ops);
            }
            drop(replica::pull(&mut b, &kb, &server, 25));
            let pending = b
                .inspect_pin_scope(b.token())
                .unwrap()
                .unwrap()
                .pending
                .unwrap();
            // Byte-identical to the crash child's request.
            let apply = Request {
                store: b.token.store,
                operation: OperationId::from_bytes([202; 16]),
                expected_revision: None,
                command: Command::ApplyPinScope(ApplyScope {
                    transition: pending.operation,
                    desired_revision: pending.revision,
                }),
            };
            (apply, fb.scan())
        };
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "data::tests::pins::scope::conversion::variants::page_matches::pending::pending_scope_p4_crash_child",
                "--nocapture",
            ])
            .env("PHI_PENDING_P4_CRASH_DIR", &fb.dir)
            .env("PHI_PENDING_P4_CRASH_PHASE", phase)
            .output()
            .unwrap();
        assert_eq!(
            child.status.code(),
            Some(if phase == "committed" { 76 } else { 75 }),
            "{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        if phase == "uncommitted" {
            assert_eq!(fb.scan().digest(), before.digest());
        }
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let profile = |store: &Store<'_, '_>| {
            live(store)
                .into_iter()
                .filter(|(_, raw)| matches!(decoded(raw).owner, PinOwner::Profile(_)))
                .count()
        };
        assert_eq!(profile(&b), if phase == "committed" { 2 } else { 0 });
        let committed = (phase == "committed").then(|| fb.scan());
        let outcome = b.execute_at(b.token(), &apply, date()).unwrap();
        assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
        if let Some(committed) = committed {
            assert_eq!(fb.scan().digest(), committed.digest(), "replay is a no-op");
        }
        assert_eq!(profile(&b), 2, "{phase}");
        assert_eq!(repairs(&b), (0, 0), "{phase}");
        assert_eq!(scope_formats(&b), vec![20], "{phase}");
        let evidence: Vec<u8> =
            b.db.query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=31",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(evidence[evidence.len() - 9], 1, "rule (a) named");
        let snapshot = fb.scan();
        let claims = live(&b);
        drop(b);
        let b = Store::open(&mut cb, &fb.path).unwrap();
        assert_eq!(live(&b), claims);
        assert_eq!(fb.scan().digest(), snapshot.digest(), "{phase}");
    }
}
