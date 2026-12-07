//! M4 review fixes: late updates of converted Pins (2026-11-04).
//!
//! Replica A converts two App Pins to Profile scope. A Pin edit of replica B
//! was dispatched before that and reaches the service only afterwards (a lost
//! request retried exactly), or reached it earlier with its response lost.
//! The late App update of a converted source identity merges into the
//! converted Profile target through the recorded kind-31 provenance, the App
//! source backup cursor advances to the arriving server version on every
//! replica, and the replicas settle strictly with no repair case.
//!
//! Rules: sync-design.md "Late updates of converted Pins" and "Ordinal zero
//! during scope conversion" (G1-F2: "No repair case or prompt is created");
//! local-transactions.md "Late updates of converted Pins".
use super::cov2_space_deferral::{Restart, run_child};
use super::replica_harness::{self as replica, Operations, Service};
use super::*;
use crate::data::pin_scope::follower::{Progress, Trigger};
use crate::data::sync::publish::Preparation;
use phi_core::{
    pin_identity::Key,
    pins::{self, Scope, scope::ApplyScope, scope::ChangeScope},
    wire::{EntityKind, PhiEntity, PinOwner, commits, value},
};

const B_TITLE: &str = "offline title from B";
const A_URL: &str = "https://late-converted.test/edited-by-a";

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
fn count(store: &Store<'_, '_>, sql: &str) -> i64 {
    store.db.query_row(sql, [], |r| r.get(0)).unwrap()
}
fn repairs(store: &Store<'_, '_>) -> (i64, i64) {
    (
        count(store, "SELECT count(*) FROM pin_identity_repairs"),
        count(
            store,
            "SELECT count(*) FROM lifecycle_journals WHERE kind=35",
        ),
    )
}
fn follow(store: &mut Store<'_, '_>) -> Progress {
    store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap()
}
/// Server version of one Pin cursor, by lineage and owner kind.
fn version(store: &Store<'_, '_>, lineage: &str, app: bool) -> i64 {
    let mut q = store
        .db
        .prepare("SELECT identity,server_version FROM entity_cursors WHERE kind=4")
        .unwrap();
    let rows: Vec<(Vec<u8>, i64)> = q
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    rows.into_iter()
        .filter_map(|(identity, version)| {
            let key = Key::decode(&identity).unwrap();
            (key.lineage() == lineage && matches!(key.owner(), PinOwner::App) == app)
                .then_some(version)
        })
        .next()
        .unwrap()
}
/// The Pin scope and repair journal (kinds 31-35: conversion provenance, page
/// matches, remote choices, held input, repair cases), byte for byte.
fn journal(store: &Store<'_, '_>) -> Vec<Vec<rusqlite::types::Value>> {
    let mut q = store
        .db
        .prepare("SELECT * FROM lifecycle_journals WHERE kind BETWEEN 31 AND 35 ORDER BY 1,2")
        .unwrap();
    let n = q.column_count();
    q.query_map([], |r| (0..n).map(|i| r.get(i)).collect())
        .unwrap()
        .collect::<Result<Vec<Vec<_>>, _>>()
        .unwrap()
}
fn prepare(f: &Fixture) {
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
fn create_pins(a: &mut Store<'_, '_>, ops: &mut Operations) {
    let created = command(
        a,
        ops,
        Command::CreatePins(pins::Create {
            owner: pins::Owner::App,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            entries: (0..2)
                .map(|n| pins::NewPin {
                    panes: Vec::new(),
                    title: format!("shared pin {n}"),
                    url: phi_core::bookmarks::creation::UrlInput::Serialized(format!(
                        "https://late-converted.test/{n}"
                    )),
                    partner: None,
                    layout: None,
                })
                .collect(),
            index: Some(0),
        }),
    );
    assert!(matches!(created, Outcome::Created { .. }));
}
/// B edits the App Pin `lineage` and dispatches it. With `delivered` the
/// service accepts the request and only the response is lost; otherwise the
/// request itself is lost. Returns the exact dispatched body.
fn dispatch_edit(
    b: &mut Store<'_, '_>,
    kb: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
    lineage: &str,
    delivered: bool,
    limit: usize,
) -> Vec<u8> {
    let row: String =
        b.db.query_row(
            "SELECT local_id FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0 AND pin_lineage=?",
            [lineage.as_bytes()],
            |r| r.get(0),
        )
        .unwrap();
    assert!(matches!(
        command(
            b,
            ops,
            Command::EditPin(pins::Edit {
                id: LocalTabId::new(row).unwrap(),
                owner: pins::Owner::App,
                scope_generation: phi_core::ids::Generation::new(0).unwrap(),
                title: Some(B_TITLE.into()),
                url: None,
            }),
        ),
        Outcome::Changed(_)
    ));
    let h = replica::pull(b, kb, server, limit);
    let prepared = match b.prepare_sync_next(b.token(), &h, ops.next(), kb).unwrap() {
        Preparation::Ready(p) => p,
        other => panic!("{other:?}"),
    };
    let attempt = b.issue_sync_commit(b.token(), prepared, kb).unwrap();
    let body = attempt.body().to_vec();
    if delivered {
        drop(server.commit(attempt.device_id(), attempt.body()));
    }
    body
}
/// A chooses Profile scope, applies it and publishes the register and the
/// converted Pins.
fn convert(
    a: &mut Store<'_, '_>,
    ka: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
    limit: usize,
) {
    replica::round(a, ka, server, ops, limit);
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
    assert!(matches!(requested, Outcome::PinScopeRequested { .. }));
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
        replica::round(a, ka, server, ops, limit);
    }
    assert!(server.entities(commits::Kind::Pin).iter().any(|e| matches!(
        &e.kind,
        Some(EntityKind::PinTab(p)) if matches!(p.owner, PinOwner::Profile(_))
    )));
}
/// A edits the URL of its converted Profile copy of `lineage`, so the
/// converted target's signature differs from every App version.
fn edit_target_url(a: &mut Store<'_, '_>, ops: &mut Operations, lineage: &str) {
    let (row, profile): (String, String) =
        a.db.query_row(
            "SELECT local_id,profile_id FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1 AND pin_dormant=0 AND pin_lineage=?",
            [lineage.as_bytes()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let s = a.inspect_pin_scope(a.token()).unwrap().unwrap();
    assert!(matches!(
        command(
            a,
            ops,
            Command::EditPin(pins::Edit {
                id: LocalTabId::new(row).unwrap(),
                owner: pins::Owner::Profile(LocalProfileId::new(profile).unwrap()),
                scope_generation: s.generation,
                title: None,
                url: Some(phi_core::bookmarks::creation::UrlInput::Serialized(
                    A_URL.into()
                )),
            }),
        ),
        Outcome::Changed(_)
    ));
}
/// The request owner settles the dispatched request with its exact bytes.
fn retry(
    b: &mut Store<'_, '_>,
    kb: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
    exact: &[u8],
    limit: usize,
) {
    let h = replica::pull(b, kb, server, limit);
    let retry = match b.prepare_sync_next(b.token(), &h, ops.next(), kb).unwrap() {
        Preparation::Ready(p) => b.issue_sync_commit(b.token(), p, kb).unwrap(),
        other => panic!("expected the exact retry, got {other:?}"),
    };
    assert_eq!(retry.body(), exact, "exact retry bytes");
    let reply = server.commit(retry.device_id(), retry.body());
    match replica::accept(b, retry, &reply) {
        crate::data::sync::publish::Progress::Accepted => {}
        crate::data::sync::publish::Progress::PullRequired => {
            replica::pull_remaining(b, &h, kb, server, limit)
        }
        other => panic!("{other:?}"),
    }
}
/// Every replica: Profile scope, nothing held, no repair, two live Profile
/// Pins with B's title on the edited one (and A's URL when A edited it), two
/// App backups, and the App backup cursor of the edited Pin at the late
/// version.
fn check(stores: &[&Store<'_, '_>], lineage: &str, url_edit: bool, before: i64, ctx: &str) {
    let settled = live(stores[0]);
    let late = version(stores[0], lineage, true);
    assert!(late > before, "{ctx}: the App source cursor advanced");
    for (n, store) in stores.iter().enumerate() {
        let who = format!("{ctx} replica {n}");
        assert_eq!(live(store), settled, "{who}");
        assert_eq!(repairs(store), (0, 0), "{who}: no repair case");
        let s = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!(s.actual, Scope::Profile, "{who}");
        assert!(s.pending.is_none(), "{who}");
        assert_eq!(
            count(
                store,
                "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=0"
            ),
            0,
            "{who}: nothing held"
        );
        assert_eq!(
            count(
                store,
                "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1 AND pin_dormant=0"
            ),
            2,
            "{who}: no duplicate Profile Pins"
        );
        assert_eq!(
            count(
                store,
                "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0"
            ),
            2,
            "{who}: two App source backups"
        );
        assert_eq!(
            version(store, lineage, true),
            late,
            "{who}: App backup cursor"
        );
    }
    let profile: Vec<_> = settled
        .iter()
        .map(|(_, raw)| decoded(raw))
        .filter(|p| matches!(p.owner, PinOwner::Profile(_)))
        .collect();
    assert_eq!(profile.len(), 2, "{ctx}");
    let edited = profile.iter().find(|p| p.pin_uuid == lineage).unwrap();
    assert_eq!(
        value(&edited.title).str(),
        B_TITLE,
        "{ctx}: B's edit is not lost"
    );
    if url_edit {
        assert_eq!(
            value(&edited.url).str(),
            A_URL,
            "{ctx}: A's edit is not lost"
        );
    }
}

#[derive(Clone, Copy, Debug)]
struct Case {
    limit: usize,
    /// The service accepted B's request before A converted (only the
    /// response was lost); otherwise the request itself was lost.
    delivered: bool,
    /// B settles before A after its retry.
    b_first: bool,
    /// Replica C follows A's choice.
    third: bool,
    /// A edits the converted target's URL before the late update arrives.
    url_edit: bool,
}

fn scenario(c: Case) {
    let ctx = format!("{c:?}");
    let limit = c.limit;
    let fa = Fixture::new_replica("account", [231; 16]);
    let fb = Fixture::new_replica("account", [232; 16]);
    let fc = Fixture::new_replica("account", [233; 16]);
    for f in [&fa, &fb, &fc] {
        prepare(f);
    }
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let mut lc = locking::AccountLock::acquire(&fc.dir).unwrap();
    let mut cc = ControlStore::open(&mut lc, &fc.identity).unwrap();
    let mut cs = Store::open(&mut cc, &fc.path).unwrap();
    let ka = replica::initialize(&mut a, 241);
    let mut server = Service::default();
    server.seed_profile(&a);
    let kb = replica::initialize(&mut b, 242);
    let kc = replica::initialize(&mut cs, 243);
    let mut ops = Operations::default();
    create_pins(&mut a, &mut ops);
    if c.third {
        replica::settle_all(
            &mut [&mut a, &mut b, &mut cs],
            &[&ka, &kb, &kc],
            &[0, 1, 2],
            &mut server,
            &mut ops,
            limit,
        );
    } else {
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
    }
    let app = live(&a);
    assert_eq!(app.len(), 2, "{ctx}");
    let lineage = decoded(&app[1].1).pin_uuid;
    let before = version(&a, &lineage, true);

    let exact = dispatch_edit(
        &mut b,
        &kb,
        &mut server,
        &mut ops,
        &lineage,
        c.delivered,
        limit,
    );
    convert(&mut a, &ka, &mut server, &mut ops, limit);
    if c.url_edit {
        edit_target_url(&mut a, &mut ops, &lineage);
        replica::round(&mut a, &ka, &mut server, &mut ops, limit);
    }
    if c.third {
        // C follows A's choice (before a lost request reaches the service).
        drop(replica::pull(&mut cs, &kc, &server, limit));
        assert!(
            matches!(follow(&mut cs), Progress::Applied { .. }),
            "{ctx}: C follows"
        );
        replica::round(&mut cs, &kc, &mut server, &mut ops, limit);
    }
    // B sees the choice while its request outcome is unknown, then settles
    // the request with its exact bytes and applies.
    drop(replica::pull(&mut b, &kb, &server, limit));
    assert!(
        matches!(follow(&mut b), Progress::Waiting(_)),
        "{ctx}: B waits for its request outcome"
    );
    retry(&mut b, &kb, &mut server, &mut ops, &exact, limit);
    let applied = follow(&mut b);
    assert!(
        matches!(applied, Progress::Applied { .. }),
        "{ctx}: {applied:?}"
    );
    let order: Vec<usize> = match (c.third, c.b_first) {
        (false, false) => vec![0, 1],
        (false, true) => vec![1, 0],
        (true, false) => vec![0, 2, 1],
        (true, true) => vec![1, 2, 0],
    };
    if c.third {
        replica::settle_all(
            &mut [&mut a, &mut b, &mut cs],
            &[&ka, &kb, &kc],
            &order,
            &mut server,
            &mut ops,
            limit,
        );
        check(&[&a, &b, &cs], &lineage, c.url_edit, before, &ctx);
    } else {
        replica::settle_all(
            &mut [&mut a, &mut b],
            &[&ka, &kb],
            &order,
            &mut server,
            &mut ops,
            limit,
        );
        check(&[&a, &b], &lineage, c.url_edit, before, &ctx);
    }
}

/// Lost request retried after the peer's conversion (COV2-2 shape) and lost
/// response (COV2-3 shape), both settle orders, at page limits 1 and 25.
#[test]
fn late_converted_update_merges_by_provenance_in_both_orders() {
    for limit in [1, 25] {
        for delivered in [false, true] {
            for b_first in [false, true] {
                scenario(Case {
                    limit,
                    delivered,
                    b_first,
                    third: false,
                    url_edit: false,
                });
            }
        }
    }
}

/// A third replica C follows A's choice before the late update exists; the
/// late update then merges into C's converted target too.
#[test]
fn late_converted_update_merges_on_a_third_following_replica() {
    for limit in [1, 25] {
        for delivered in [false, true] {
            for b_first in [false, true] {
                scenario(Case {
                    limit,
                    delivered,
                    b_first,
                    third: true,
                    url_edit: false,
                });
            }
        }
    }
}

/// The converted target's signature differs from the late update (A edited
/// its URL, B's late update changes the title). Provenance, not signature, is
/// the proof of lineage: the field merge keeps both edits.
#[test]
fn late_converted_update_with_a_different_signature_merges_by_provenance() {
    for limit in [1, 25] {
        for b_first in [false, true] {
            scenario(Case {
                limit,
                delivered: false,
                b_first,
                third: false,
                url_edit: true,
            });
        }
    }
}

/// Negative: a late update of an identity that was not converted (the
/// converted Profile target itself, already in the active scope) takes the
/// ordinary stable-scope landing. The App source backups stay unchanged.
#[test]
fn late_update_of_an_unconverted_identity_lands_ordinarily() {
    for limit in [1, 25] {
        let ctx = format!("limit={limit}");
        let fa = Fixture::new_replica("account", [234; 16]);
        let fb = Fixture::new_replica("account", [235; 16]);
        for f in [&fa, &fb] {
            prepare(f);
        }
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let ka = replica::initialize(&mut a, 244);
        let mut server = Service::default();
        server.seed_profile(&a);
        let kb = replica::initialize(&mut b, 245);
        let mut ops = Operations::default();
        create_pins(&mut a, &mut ops);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        let lineage = decoded(&live(&a)[1].1).pin_uuid;
        convert(&mut a, &ka, &mut server, &mut ops, limit);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        let app_before = (version(&a, &lineage, true), version(&b, &lineage, true));
        let journal_before = journal(&a);
        // B edits its converted Profile Pin; the request is lost and retried
        // after A's own unrelated round.
        let row: String =
            b.db.query_row(
                "SELECT local_id FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1 AND pin_dormant=0 AND pin_lineage=?",
                [lineage.as_bytes()],
                |r| r.get(0),
            )
            .unwrap();
        let profile: String =
            b.db.query_row(
                "SELECT profile_id FROM tab_rows WHERE local_id=?",
                [&row],
                |r| r.get(0),
            )
            .unwrap();
        let s = b.inspect_pin_scope(b.token()).unwrap().unwrap();
        assert!(matches!(
            command(
                &mut b,
                &mut ops,
                Command::EditPin(pins::Edit {
                    id: LocalTabId::new(row).unwrap(),
                    owner: pins::Owner::Profile(LocalProfileId::new(profile).unwrap()),
                    scope_generation: s.generation,
                    title: Some(B_TITLE.into()),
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
        let exact = b
            .issue_sync_commit(b.token(), prepared, &kb)
            .unwrap()
            .body()
            .to_vec();
        drop(h);
        replica::round(&mut a, &ka, &mut server, &mut ops, limit);
        retry(&mut b, &kb, &mut server, &mut ops, &exact, limit);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        for (store, who) in [(&a, "A"), (&b, "B")] {
            assert_eq!(repairs(store), (0, 0), "{ctx} {who}");
            let profile = live(store)
                .iter()
                .map(|(_, raw)| decoded(raw))
                .find(|p| p.pin_uuid == lineage && matches!(p.owner, PinOwner::Profile(_)))
                .unwrap();
            assert_eq!(value(&profile.title).str(), B_TITLE, "{ctx} {who}");
        }
        assert_eq!(
            (version(&a, &lineage, true), version(&b, &lineage, true)),
            app_before,
            "{ctx}: App source backups unchanged"
        );
        assert_eq!(
            journal(&a),
            journal_before,
            "{ctx}: no Pin scope journal record"
        );
    }
}

/// A real process exit inside and right after the COMMIT of the page that
/// merges the late update on A, and a plain reopen. Afterwards: the journal
/// is byte-identical (the merge writes no record, and mount recomputes the
/// kind-31 provenance it reads), the merge happened exactly once, there is no
/// duplicate Pin, and the replicas settle strictly.
#[test]
fn late_converted_update_merge_survives_reopen_and_process_exit() {
    for limit in [1, 25] {
        for restart in [
            Restart::Reopen,
            Restart::ExitUncommitted,
            Restart::ExitCommitted,
        ] {
            exit_scenario(limit, restart);
        }
    }
}

fn exit_scenario(limit: usize, restart: Restart) {
    let ctx = format!("limit={limit} restart={restart:?}");
    let fa = Fixture::new_replica("account", [236; 16]);
    let fb = Fixture::new_replica("account", [237; 16]);
    for f in [&fa, &fb] {
        prepare(f);
    }
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let mut server = Service::default();
    let mut ops = Operations::default();
    let ka;
    let kb;
    let lineage;
    let before;
    let journal_before;
    {
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        ka = replica::initialize(&mut a, 221);
        server.seed_profile(&a);
        kb = replica::initialize(&mut b, 222);
        create_pins(&mut a, &mut ops);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        lineage = decoded(&live(&a)[1].1).pin_uuid;
        before = version(&a, &lineage, true);
        let exact = dispatch_edit(&mut b, &kb, &mut server, &mut ops, &lineage, false, limit);
        convert(&mut a, &ka, &mut server, &mut ops, limit);
        // B settles its request with the exact bytes while its follower still
        // waits; the late App update is now the only new service row for A.
        drop(replica::pull(&mut b, &kb, &server, limit));
        retry(&mut b, &kb, &mut server, &mut ops, &exact, limit);
        journal_before = journal(&a);
        if !restart.exits() {
            drop(replica::pull(&mut a, &ka, &server, limit));
            assert_eq!(
                version(&a, &lineage, true),
                version(&b, &lineage, true),
                "{ctx}"
            );
        }
    }
    if restart.exits() {
        // The child lands the late update's page; the exit lands inside or
        // right after its COMMIT.
        run_child(&fa, &server, restart, "pull", 221, limit);
    }
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    assert_eq!(journal(&a), journal_before, "{ctx}: journal byte-identical");
    if restart == Restart::ExitUncommitted {
        assert_eq!(version(&a, &lineage, true), before, "{ctx}: nothing landed");
        drop(replica::pull(&mut a, &ka, &server, limit));
    }
    // Landed exactly once: the App backup cursor is at the late version, the
    // target owes the merged title, nothing is held, no duplicate Pin.
    assert_eq!(
        version(&a, &lineage, true),
        version(&b, &lineage, true),
        "{ctx}"
    );
    assert_eq!(
        count(
            &a,
            "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=0"
        ),
        0,
        "{ctx}: nothing held"
    );
    assert_eq!(
        count(
            &a,
            "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1 AND pin_dormant=0"
        ),
        2,
        "{ctx}: no duplicate Pin"
    );
    let title: String = a
        .db
        .query_row(
            "SELECT title FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1 AND pin_dormant=0 AND pin_lineage=?",
            [lineage.as_bytes()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(title, B_TITLE, "{ctx}: merged into the converted target");
    // A further reopen keeps the Store byte-identical.
    let digest = fa.scan().digest().to_vec();
    drop(a);
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    assert_eq!(fa.scan().digest().to_vec(), digest, "{ctx}");
    assert!(matches!(follow(&mut b), Progress::Applied { .. }), "{ctx}");
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
    check(&[&a, &b], &lineage, false, before, &ctx);
}
