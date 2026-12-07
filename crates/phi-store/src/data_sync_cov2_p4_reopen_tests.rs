//! M4 coverage cells, second pass (2026-11-04), cell 4: Store reopen and a
//! real process exit while Pin input is held under a pending scope choice with
//! a P4 match pending.
//!
//! Replica A converts two App Pins to Profile scope and publishes. Replica B,
//! which still has a Pin edit dispatched with an unknown outcome, receives A's
//! choice (pending on B) and A's converted Pins, which B holds raw with
//! kind-34 input records. The converted Pins are P4 matches of B's own
//! conversion. The follower reports a typed `RequestOutcome` wait. Across a
//! reopen or a real exit the held input, the pending choice, the kind-34
//! records and the typed wait are unchanged; the exact retry then settles the
//! request, Apply consumes the matches, and the replicas settle strictly.
use super::cov2_space_deferral::{Restart, run_child};
use super::replica_harness::{self as replica, Operations, Service};
use super::*;
use crate::data::pin_scope::follower::{Dependency, Progress, Trigger};
use crate::data::sync::publish::Preparation;
use phi_core::{
    pins::{self, Scope, scope::ApplyScope, scope::ChangeScope},
    wire::{EntityKind, PhiEntity, PinOwner, commits, value},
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
/// Live claimed Pin identities and their server payloads.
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
fn rows(db: &Connection, sql: &str) -> Vec<Vec<rusqlite::types::Value>> {
    let mut q = db.prepare(sql).unwrap();
    let n = q.column_count();
    q.query_map([], |r| (0..n).map(|i| r.get(i)).collect())
        .unwrap()
        .collect::<Result<Vec<Vec<_>>, _>>()
        .unwrap()
}
/// Held Pin input (raw ledger), kind-34 input records and Pin scope register
/// rows, byte for byte.
#[derive(Debug, PartialEq)]
struct Held {
    ledger: Vec<Vec<rusqlite::types::Value>>,
    records: Vec<Vec<rusqlite::types::Value>>,
    settings: Vec<Vec<rusqlite::types::Value>>,
    batches: Vec<Vec<rusqlite::types::Value>>,
}
fn held(store: &Store<'_, '_>) -> Held {
    Held {
        ledger: rows(
            &store.db,
            "SELECT * FROM unreadable_arrivals ORDER BY 1,2,3",
        ),
        records: rows(
            &store.db,
            "SELECT * FROM lifecycle_journals WHERE kind=34 ORDER BY 1,2,3",
        ),
        settings: rows(&store.db, "SELECT * FROM data_settings"),
        batches: rows(&store.db, "SELECT * FROM prepared_batches ORDER BY 1,2,3"),
    }
}
fn held_pins(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=0",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
fn records(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM lifecycle_journals WHERE kind=34",
            [],
            |r| r.get(0),
        )
        .unwrap()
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
fn follow(store: &mut Store<'_, '_>) -> Progress {
    store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap()
}
/// The comparable part of a typed wait (attempt counters and retry deadlines
/// are session state of the follower and restart after a reopen).
fn wait_of(
    progress: &Progress,
) -> (
    crate::data::pin_scope::follower::Failure,
    Vec<Dependency>,
    StoreRevision,
) {
    let Progress::Waiting(w) = progress else {
        panic!("expected a typed wait, got {progress:?}")
    };
    (
        w.failure.clone(),
        w.dependencies.clone(),
        w.observed_revision,
    )
}

/// How B's offline Pin edit stands when A's choice reaches B.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Request0 {
    /// Prepared (a durable reservation) but never dispatched: typed wait
    /// `UnsentRequest`.
    Unsent,
    /// Dispatched; it never reached the service: typed wait `RequestOutcome`.
    Lost,
    /// Dispatched and accepted by the service; only the response was lost:
    /// typed wait `RequestOutcome`.
    Delivered,
}

/// Rules asserted:
/// - local-transactions.md "Pin input during a pending scope choice": "holds
///   every incoming Pin arrival and death raw in the durable ledger" and
///   "Nothing is lost or reinterpreted while held, and the held ledger
///   survives reopen"; "Apply consumes held coupled input"; "The merge is
///   derived only from the embedded source images, cursors and kind-34
///   records, and mount reconstructs it."
/// - sync-design.md: "Populated pending scope pages now capture exact
///   authenticated Pin input in kind-34 history, atomically with the ordinary
///   page."
/// - local-transactions.md wait categories: `UnsentRequest`, "A
///   never-dispatched Pin reservation is retained"; "Publication owner
///   withdraws the obsolete reservation".
/// - G1-F2 owner policy (2026-10-30): the second device's conversion
///   associates every arrival at its own ordinal-zero identity automatically,
///   with no repair case.
#[test]
fn cov2_reopen_while_pin_input_is_held_under_pending_scope_then_apply() {
    for limit in [1, 25] {
        for restart in [
            Restart::Reopen,
            Restart::ExitUncommitted,
            Restart::ExitCommitted,
        ] {
            run(limit, restart, Request0::Unsent);
        }
    }
}

/// Defect witness COV2-2 (docs/testing.md "M4 coverage cells, second pass").
/// B's dispatched App-scope Pin edit never reached the service, so its exact
/// retry is accepted after A converted. Rules: sync-design.md "Stable-scope
/// Pin landing policy": "Scope disagreement or a moved generation parks
/// original live bytes and deaths"; local-transactions.md "Dormant Pin copies
/// for another scope": a held live Pin whose "owner resolves locally but in a
/// scope other than the actual one: App under Profile" is dormant, "not held
/// work". Observed at the strict fixed point: both replicas keep that App
/// update raw (reason 3, disposition 0), not classified dormant, because each
/// holds a claimed App source backup for the identity; A's backup cursor stays
/// at the pre-conversion version while B's is at the retried version, so the
/// replicas diverge.
#[test]
fn cov2_lost_pin_request_retried_after_peer_conversion_settles_strictly() {
    for limit in [1, 25] {
        run(limit, Restart::Reopen, Request0::Lost);
    }
}

/// Defect witness COV2-3 (docs/testing.md "M4 coverage cells, second pass").
/// B's dispatched App-scope Pin edit reached the service and A landed it before
/// converting; only B's response was lost. B's exact retry meets the stale-CAS
/// conflict and the drained pull returns B's own accepted write, held under
/// the pending choice. Rule: G1-F2 owner policy (2026-10-30, docs/testing.md
/// and local-transactions.md): the second device "associates every arrival at
/// its own ordinal-zero identity automatically. No repair case or prompt is
/// created." Observed: the follower reports `RepairRequired` for the edited
/// Pin's component (inputs: B's own App write at the cursor's version and A's
/// Profile copy) instead of applying.
#[test]
fn cov2_lost_response_pin_retry_conflict_then_apply_without_repair() {
    for limit in [1, 25] {
        run(limit, Restart::Reopen, Request0::Delivered);
    }
}

fn run(limit: usize, restart: Restart, request: Request0) {
    let ctx = format!("limit={limit} restart={restart:?} request={request:?}");
    let expected = if request == Request0::Unsent {
        Dependency::UnsentRequest
    } else {
        Dependency::RequestOutcome
    };
    let fa = Fixture::new_replica("account", [211; 16]);
    let fb = Fixture::new_replica("account", [212; 16]);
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
    let ka = replica::initialize(&mut a, 221);
    let mut server = Service::default();
    server.seed_profile(&a);
    let mut ops = Operations::default();
    let kb;
    let app;
    let lineage;
    let exact;
    let snapshot;
    let wait;
    let state;
    {
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        kb = replica::initialize(&mut b, 222);
        let created = command(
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
                            "https://cov2-p4.test/{n}"
                        )),
                        partner: None,
                        layout: None,
                    })
                    .collect(),
                index: Some(0),
            }),
        );
        assert!(matches!(created, Outcome::Created { .. }), "{ctx}");
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        app = live(&a);
        assert_eq!(app.len(), 2, "{ctx}");
        assert_eq!(live(&b), app, "{ctx}");

        // B edits one Pin and dispatches it; the response is lost, so the
        // request outcome is unknown.
        lineage = decoded(&app[0].1).pin_uuid;
        let row: String =
            b.db.query_row(
                "SELECT local_id FROM tab_rows WHERE row_kind=3 AND pin_lineage=?",
                [lineage.as_bytes()],
                |r| r.get(0),
            )
            .unwrap();
        assert!(matches!(
            command(
                &mut b,
                &mut ops,
                Command::EditPin(pins::Edit {
                    id: LocalTabId::new(row).unwrap(),
                    owner: pins::Owner::App,
                    scope_generation: phi_core::ids::Generation::new(0).unwrap(),
                    title: Some("offline title from B".into()),
                    url: None,
                }),
            ),
            Outcome::Changed(_)
        ));
        let h = replica::pull(&mut b, &kb, &server, limit);
        let prepared = match b.prepare_sync_next(b.token(), &h, ops.next(), &kb).unwrap() {
            Preparation::Ready(p) => p,
            other => panic!("{ctx}: {other:?}"),
        };
        exact = if request == Request0::Unsent {
            // The reservation is durable; nothing was dispatched.
            drop(prepared);
            None
        } else {
            let attempt = b.issue_sync_commit(b.token(), prepared, &kb).unwrap();
            let body = attempt.body().to_vec();
            assert!(
                commits::Request::restore(&body)
                    .unwrap()
                    .entries()
                    .iter()
                    .any(|e| e.kind == commits::Kind::Pin),
                "{ctx}: the dispatched request carries the Pin edit"
            );
            if request == Request0::Delivered {
                // The request reached the service; only its response is lost.
                drop(server.commit(attempt.device_id(), attempt.body()));
            }
            drop(attempt);
            Some(body)
        };
        drop(h);

        // A lands what the service has (B's edit when it was delivered), then
        // chooses Profile scope, applies it and publishes the register and the
        // converted Pins.
        replica::round(&mut a, &ka, &mut server, &mut ops, limit);
        let s = a.inspect_pin_scope(a.token()).unwrap().unwrap();
        let choice = Request {
            store: a.token.store,
            operation: ops.next(),
            expected_revision: None,
            command: Command::ChangePinScope(ChangeScope {
                source: s.actual,
                target: Scope::Profile,
                generation: s.generation,
                preferred_profile: None,
                preferred_space: None,
            }),
        };
        let requested = a.execute_at(a.token(), &choice, date()).unwrap();
        assert!(
            matches!(requested, Outcome::PinScopeRequested { .. }),
            "{ctx}"
        );
        let apply = Request {
            store: a.token.store,
            operation: ops.next(),
            expected_revision: None,
            command: Command::ApplyPinScope(ApplyScope {
                transition: choice.operation,
                desired_revision: requested.revision(),
            }),
        };
        assert!(matches!(
            a.execute_at(a.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        for _ in 0..3 {
            replica::round(&mut a, &ka, &mut server, &mut ops, limit);
        }
        assert!(
            server.entities(commits::Kind::Pin).iter().any(|e| matches!(
                &e.kind,
                Some(EntityKind::PinTab(p)) if matches!(p.owner, PinOwner::Profile(_))
            )),
            "{ctx}: A published converted Profile Pins"
        );

        if !restart.exits() {
            drop(replica::pull(&mut b, &kb, &server, limit));
        }
        if restart.exits() {
            // The child process lands the pages below.
            snapshot = None;
            wait = None;
            state = None;
        } else {
            let pending = b.inspect_pin_scope(b.token()).unwrap().unwrap();
            assert!(pending.pending.is_some(), "{ctx}: B's choice is pending");
            assert_eq!(pending.actual, Scope::App, "{ctx}");
            assert!(held_pins(&b) > 0, "{ctx}: A's Pins are held raw");
            assert!(records(&b) > 0, "{ctx}: kind-34 input records");
            let progress = follow(&mut b);
            let w = wait_of(&progress);
            assert!(w.1.contains(&expected), "{ctx}: typed wait {progress:?}");
            snapshot = Some((held(&b), fb.scan().digest().to_vec()));
            wait = Some(w);
            state = Some(pending);
        }
    }
    if restart.exits() {
        run_child(&fb, &server, restart, "pull", 222, limit);
    }
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    if let Some((before, digest)) = &snapshot {
        // Reopen: byte-identical Store; same held input, kind-34 records,
        // pending choice and typed wait.
        assert_eq!(fb.scan().digest().as_slice(), digest.as_slice(), "{ctx}");
        assert_eq!(&held(&b), before, "{ctx}");
        assert_eq!(b.inspect_pin_scope(b.token()).unwrap(), state, "{ctx}");
        let progress = follow(&mut b);
        assert_eq!(Some(wait_of(&progress)), wait, "{ctx}: typed wait");
    } else {
        if restart == Restart::ExitUncommitted {
            // The exit inside the first page COMMIT left nothing of it; the
            // same pages land now.
            drop(replica::pull(&mut b, &kb, &server, limit));
        }
        let pending = b.inspect_pin_scope(b.token()).unwrap().unwrap();
        assert!(pending.pending.is_some(), "{ctx}: B's choice is pending");
        assert_eq!(pending.actual, Scope::App, "{ctx}");
        assert!(held_pins(&b) > 0, "{ctx}: A's Pins are held raw");
        assert!(records(&b) > 0, "{ctx}: kind-34 input records");
        let progress = follow(&mut b);
        assert!(
            wait_of(&progress).1.contains(&expected),
            "{ctx}: typed wait {progress:?}"
        );
        // A further in-process reopen keeps it all byte-identical.
        let before = (held(&b), fb.scan().digest().to_vec(), wait_of(&progress));
        let pending = b.inspect_pin_scope(b.token()).unwrap();
        drop(b);
        b = Store::open(&mut cb, &fb.path).unwrap();
        assert_eq!(fb.scan().digest().to_vec(), before.1, "{ctx}");
        assert_eq!(held(&b), before.0, "{ctx}");
        assert_eq!(b.inspect_pin_scope(b.token()).unwrap(), pending, "{ctx}");
        assert_eq!(wait_of(&follow(&mut b)), before.2, "{ctx}");
    }

    if let Some(exact) = &exact {
        // The request owner settles the dispatched request with its exact
        // bytes.
        let h = replica::pull(&mut b, &kb, &server, limit);
        let retry = match b.prepare_sync_next(b.token(), &h, ops.next(), &kb).unwrap() {
            Preparation::Ready(p) => b.issue_sync_commit(b.token(), p, &kb).unwrap(),
            other => panic!("{ctx}: expected the exact retry, got {other:?}"),
        };
        assert_eq!(retry.body(), exact.as_slice(), "{ctx}: exact retry bytes");
        let reply = server.commit(retry.device_id(), retry.body());
        match replica::accept(&mut b, retry, &reply) {
            crate::data::sync::publish::Progress::Accepted => {}
            crate::data::sync::publish::Progress::PullRequired => {
                replica::pull_remaining(&mut b, &h, &kb, &server, limit)
            }
            other => panic!("{ctx}: {other:?}"),
        }
    } else {
        // The publication owner withdraws the obsolete reservation in an
        // ordinary round; no Pin is published while the choice is pending.
        let before = server.deliveries.len();
        replica::round(&mut b, &kb, &mut server, &mut ops, limit);
        for d in &server.deliveries[before..] {
            assert!(
                commits::Request::restore(&d.body)
                    .unwrap()
                    .entries()
                    .iter()
                    .all(|e| e.kind != commits::Kind::Pin),
                "{ctx}: a Pin was published while the choice is pending"
            );
        }
    }
    // Apply now consumes the held input as P4 matches.
    let progress = follow(&mut b);
    assert!(
        matches!(progress, Progress::Applied { .. }),
        "{ctx}: {progress:?}"
    );
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
    assert_eq!(repairs(&a), (0, 0), "{ctx}: A");
    assert_eq!(
        repairs(&b),
        (0, 0),
        "{ctx}: B: matched without a repair case"
    );
    let settled = live(&a);
    assert_eq!(settled, live(&b), "{ctx}");
    let profile: Vec<_> = settled
        .iter()
        .map(|(_, raw)| decoded(raw))
        .filter(|p| matches!(p.owner, PinOwner::Profile(_)))
        .collect();
    assert_eq!(profile.len(), 2, "{ctx}: one Profile identity per Pin");
    for p in &profile {
        let expected = if p.pin_uuid == lineage {
            "offline title from B".to_owned()
        } else {
            value(
                &decoded(
                    &app.iter()
                        .find(|(_, raw)| decoded(raw).pin_uuid == p.pin_uuid)
                        .unwrap()
                        .1,
                )
                .title,
            )
            .str()
            .to_owned()
        };
        assert_eq!(
            value(&p.title).str(),
            expected,
            "{ctx}: B's edit is not lost"
        );
    }
    for (store, who) in [(&a, "A"), (&b, "B")] {
        let s = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!(s.actual, Scope::Profile, "{ctx} {who}");
        assert!(s.pending.is_none(), "{ctx} {who}");
        assert_eq!(held_pins(store), 0, "{ctx} {who}: nothing held");
        let rows: i64 = store
            .db
            .query_row(
                "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1 AND pin_dormant=0",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rows, 2, "{ctx} {who}: no duplicate Profile Pins");
    }
}
