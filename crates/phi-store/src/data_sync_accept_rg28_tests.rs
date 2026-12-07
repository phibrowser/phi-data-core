//! M4 review fix R-g2-8 (2026-11-10): late deaths of converted Pins. An
//! initiator converts a live App split pair to Profile and publishes both
//! Profile copies; a peer then tombstones App halves. The death lands on the
//! initiator's backup and propagates to its converted copy as an ordinary
//! stamped local deletion; the adopter matches the surviving copy as
//! dead-partner equal state. Synthetic service and temporary Stores only.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Shape {
    /// One App half dies after the initiator published its copies.
    OneHalf,
    /// The peer deletes the whole unit: both App halves die.
    WholeUnit,
    /// The initiator owes an unpublished edit of the dead half's copy.
    EditWins,
    /// The propagation commit fails once after the page committed; reopen.
    /// The step then runs in the next sync round (after its pull, with the
    /// domain key), never on a stable Wake (review R-g2-12 ruling).
    Failpoint,
}

fn summary_rows(store: &Store<'_, '_>) -> Vec<(i64, String, bool)> {
    store
        .db
        .prepare("SELECT pin_owner_kind,title,split_partner IS NOT NULL FROM tab_rows WHERE row_kind=3 AND pin_dormant=0 ORDER BY 1,2")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn copy_identity(store: &Store<'_, '_>, title: &str) -> Vec<u8> {
    store
        .db
        .query_row(
            "SELECT c.identity FROM entity_cursors c JOIN tab_rows t ON t.local_id=c.local_claim WHERE c.kind=4 AND t.row_kind=3 AND t.pin_owner_kind=1 AND t.title=?",
            [title],
            |r| r.get(0),
        )
        .unwrap()
}
fn deletion_decisions(store: &Store<'_, '_>, identity: &[u8]) -> usize {
    crate::data::pins::local_deletion::reservations(&store.db, None)
        .unwrap()
        .iter()
        .filter(|r| r.identity.encode() == identity)
        .count()
}
fn tombstones_sent(server: &Service, identity: &[u8]) -> usize {
    let t = tag(identity);
    server
        .deliveries
        .iter()
        .map(|d| {
            commits::Request::restore(&d.body)
                .unwrap()
                .entries()
                .iter()
                .filter(|e| e.tag == t && e.deleted)
                .count()
        })
        .sum()
}
fn wake(store: &mut Store<'_, '_>, trigger: Trigger) -> Progress {
    store
        .follow_pin_scope_at(store.token(), 0, trigger, Some(date()))
        .unwrap()
}

/// Two replicas (initiator and adopter, both device orders) or three with a
/// late joiner, at the given page limit.
fn run(first_is_a: bool, shape: Shape, late_joiner: bool, limit: usize) {
    let ctx = format!("first_is_a={first_is_a} {shape:?} late_joiner={late_joiner} limit={limit}");
    let fixtures = [
        Fixture::new_replica("account", [161; 16]),
        Fixture::new_replica("account", [162; 16]),
        Fixture::new_replica("account", [163; 16]),
    ];
    for f in &fixtures {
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
    let [fa, fb, fc] = &fixtures;
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut lc = locking::AccountLock::acquire(&fc.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut cc = ControlStore::open(&mut lc, &fc.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let mut c = Store::open(&mut cc, &fc.path).unwrap();
    let ka = replica::initialize(&mut a, 191);
    let kb = replica::initialize(&mut b, 192);
    let kc = replica::initialize(&mut c, 193);
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    let ids = create_pins(&mut a, &mut ops, "rv", 1_000_020);
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    let app0 = identity_of(&a, 4, ids[0].as_str());
    let app1 = identity_of(&a, 4, ids[1].as_str());
    let (init, ki, adopt, kd) = if first_is_a {
        (&mut a, &ka, &mut b, &kb)
    } else {
        (&mut b, &kb, &mut a, &ka)
    };
    // The initiator converts and publishes both Profile copies.
    change_scope(init, &mut ops);
    assert!(
        matches!(wake(init, Trigger::Wake), Progress::Applied { .. }),
        "{ctx}"
    );
    for _ in 0..6 {
        replica::round(init, ki, &mut server, &mut ops, limit);
    }
    assert_eq!(
        server.entities(commits::Kind::Pin).len(),
        4,
        "{ctx}: both copies published"
    );
    let copy0 = copy_identity(init, "rv pin 0");
    let copy1 = copy_identity(init, "rv pin 1");
    if shape == Shape::EditWins {
        let (id, profile): (String, String) = init
            .db
            .query_row("SELECT local_id,pin_owner_id FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1 AND title='rv pin 1'", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        let out = command(
            init,
            &mut ops,
            Command::EditPin(pins::Edit {
                id: LocalTabId::new(id).unwrap(),
                owner: pins::Owner::Profile(LocalProfileId::new(profile).unwrap()),
                scope_generation: init
                    .inspect_pin_scope(init.token())
                    .unwrap()
                    .unwrap()
                    .generation,
                title: Some("edited copy".into()),
                url: None,
            }),
            4_000_000,
        );
        assert!(matches!(out, Outcome::Changed(_)), "{ctx}: {out:?}");
    }
    server.tombstone(&tag(&app1));
    if shape == Shape::WholeUnit {
        server.tombstone(&tag(&app0));
    }
    // The adopter meets the copies and the App death together; the held
    // live copy of its dead partner is not `PartnerInput`.
    drop(replica::pull(adopt, kd, &server, limit));
    if let Progress::Waiting(w) = wake(adopt, Trigger::Wake) {
        assert!(
            !w.dependencies.contains(&Dependency::PartnerInput),
            "{ctx}: {w:?}"
        );
    }
    if shape == Shape::Failpoint {
        init.failure = Some(crate::data::tests::Failure::LateDeathPropagation);
        let mut failed = false;
        for _ in 0..8 {
            match replica::first_pull(init, ki, &server, limit) {
                Err(Error::Storage(None)) => {
                    failed = true;
                    break;
                }
                Ok(_) => continue,
                Err(e) => panic!("{ctx}: {e:?}"),
            }
        }
        assert!(failed, "{ctx}: the failpoint is reached after the page");
        init.failure = None;
        // The page committed: the backup is retired; the copy is still live.
        assert!(
            !summary_rows(init)
                .iter()
                .any(|r| r.0 == 0 && r.1 == "rv pin 1"),
            "{ctx}"
        );
        assert!(
            summary_rows(init)
                .iter()
                .any(|r| r.0 == 1 && r.1 == "rv pin 1"),
            "{ctx}"
        );
        assert_eq!(deletion_decisions(init, &copy1), 0, "{ctx}");
    }
    // Reopen every replica (the failpoint variant resumes the step on its
    // next Wake or page), then settle strictly.
    let order: Vec<usize> = if first_is_a { vec![1, 0] } else { vec![0, 1] };
    drop(a);
    drop(b);
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    if late_joiner {
        for _ in 0..6 {
            replica::round(&mut c, &kc, &mut server, &mut ops, limit);
            wake(&mut c, Trigger::Wake);
        }
        // Page order decides the joiner's path: with large pages it lands the
        // copies in the adopted scope and parks the App survivor as a dormant
        // copy (the harness's listed wait); with single-entry pages it claims
        // the App Pin first and converts it like the other replicas.
        let parked = crate::data::pins::dormant::count(&c.db).unwrap() > 0;
        let dormant: &[(usize, &[u8])] = if parked { &[(2, app0.as_slice())] } else { &[] };
        replica::settle_waiting(
            &mut [&mut a, &mut b, &mut c],
            &[&ka, &kb, &kc],
            &[2, order[0], order[1]],
            &mut server,
            &mut ops,
            limit,
            replica::Waits {
                dormant_copies: dormant,
                ..Default::default()
            },
        );
    } else {
        replica::settle_all(
            &mut [&mut a, &mut b],
            &[&ka, &kb],
            &order,
            &mut server,
            &mut ops,
            limit,
        );
    }
    let (init, adopt) = if first_is_a { (&a, &b) } else { (&b, &a) };
    let deleted = |identity: &[u8]| server.rows.get(&tag(identity)).is_some_and(|r| r.deleted);
    match shape {
        Shape::EditWins => {
            // The owed edit wins: nothing is deleted, the edit is published.
            assert_eq!(deletion_decisions(init, &copy1), 0, "{ctx}");
            assert_eq!(tombstones_sent(&server, &copy1), 0, "{ctx}");
            assert!(!deleted(&copy1), "{ctx}");
            // The initiator keeps the edited copy; the adopter (and a late
            // joiner) end Applied in Profile with the copy's fields.
            let mut replicas = vec![(init, "initiator"), (adopt, "adopter")];
            if late_joiner {
                replicas.push((&c, "late joiner"));
            }
            for (st, who) in replicas {
                let state = st.inspect_pin_scope(st.token()).unwrap().unwrap();
                assert_eq!(
                    (state.actual, state.pending.is_some()),
                    (pins::Scope::Profile, false),
                    "{ctx} {who}"
                );
                let titles: Vec<String> = summary_rows(st)
                    .into_iter()
                    .filter(|r| r.0 == 1)
                    .map(|r| r.1)
                    .collect();
                assert_eq!(
                    titles,
                    vec!["edited copy".to_string(), "rv pin 0".to_string()],
                    "{ctx} {who}"
                );
            }
        }
        Shape::WholeUnit => {
            for copy in [&copy0, &copy1] {
                assert_eq!(deletion_decisions(init, copy), 1, "{ctx}");
                assert_eq!(tombstones_sent(&server, copy), 1, "{ctx}");
                assert!(deleted(copy), "{ctx}");
            }
            for st in [init, adopt] {
                assert!(
                    summary_rows(st).iter().all(|r| r.0 != 1),
                    "{ctx}: no Profile copy left"
                );
            }
        }
        Shape::OneHalf | Shape::Failpoint => {
            assert_eq!(
                deletion_decisions(init, &copy1),
                1,
                "{ctx}: exactly one decision"
            );
            assert_eq!(
                tombstones_sent(&server, &copy1),
                1,
                "{ctx}: exactly one tombstone"
            );
            assert!(deleted(&copy1), "{ctx}");
            assert!(!deleted(&copy0), "{ctx}");
            for (st, who) in [(init, "initiator"), (adopt, "adopter")] {
                let rows = summary_rows(st);
                assert_eq!(
                    rows.iter()
                        .filter(|r| r.0 == 1)
                        .cloned()
                        .collect::<Vec<_>>(),
                    vec![(1, "rv pin 0".to_string(), false)],
                    "{ctx} {who}: the surviving copy keeps no physical partner"
                );
                assert!(
                    replica::death_matched_waits(st).contains(&copy0),
                    "{ctx} {who}: the surviving copy's wait is death-matched"
                );
            }
        }
    }
    for st in [&mut a, &mut b] {
        assert_eq!(wake(st, Trigger::ExplicitRetry), Progress::Stable, "{ctx}");
    }
}

#[test]
fn rg28_adopter_a_first_late_death_after_initiator_published() {
    for limit in [25, 1] {
        run(true, Shape::OneHalf, false, limit);
    }
}
#[test]
fn rg28_adopter_b_first_late_death_after_initiator_published() {
    for limit in [25, 1] {
        run(false, Shape::OneHalf, false, limit);
    }
}
/// R-g2-8c: a late joiner joins after the copies were published and the App
/// half died. It holds the partner's death only as an LJ-1 tag-only record;
/// the ordinary page pass (lj3) or, when its adopted choice is already
/// pending, the follower's pre-Apply death landing identifies it, so the
/// joiner converts and all three replicas reach the strict fixed point.
#[test]
fn rg28_three_replicas_late_joiner_after_published_copies_then_death() {
    for limit in [25, 1] {
        run(true, Shape::OneHalf, true, limit);
    }
}
#[test]
fn rg28_whole_unit_deletion_removes_both_converted_copies() {
    for limit in [25, 1] {
        run(true, Shape::WholeUnit, false, limit);
    }
}
/// R-g2-8b (fixed 2026-11-11, acceptor's ruling): the initiator's edit of
/// the copy wins and the copy stays published. An adopter whose own source
/// died holds that live copy: the survivor converts as a P4 dead-partner match
/// awaiting the copy's lineage, the held copy is the partner the arrival pair
/// supplies and lands right after Apply, completing the wait. The adopter
/// reaches `Applied`; both device orders, with and without a late joiner, at
/// limits 25 and 1, settle strictly.
#[test]
fn rg28_owed_local_edit_of_the_copy_wins_over_a_late_death() {
    for limit in [25, 1] {
        for first_is_a in [true, false] {
            for late_joiner in [false, true] {
                run(first_is_a, Shape::EditWins, late_joiner, limit);
            }
        }
    }
}
#[test]
fn rg28_failpoint_between_backup_landing_and_propagation_is_idempotent() {
    for limit in [25, 1] {
        run(true, Shape::Failpoint, false, limit);
    }
}

/// A late death of an identity this replica did not convert keeps the
/// ordinary policy: a Profile Pin created after the conversion and later
/// tombstoned lands as an ordinary death on both replicas, with no deletion
/// decision and no tombstone published by either replica.
#[test]
fn rg28_late_death_of_an_unconverted_identity_lands_ordinarily() {
    let fa = Fixture::new_replica("account", [164; 16]);
    let fb = Fixture::new_replica("account", [165; 16]);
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
    let ka = replica::initialize(&mut a, 194);
    let kb = replica::initialize(&mut b, 195);
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    create_pins(&mut a, &mut ops, "rv", 1_000_020);
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    change_scope(&mut a, &mut ops);
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    let profile: String =
        a.db.query_row(
            "SELECT local_id FROM profiles ORDER BY local_id LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let generation = a.inspect_pin_scope(a.token()).unwrap().unwrap().generation;
    let Outcome::Created { ids, .. } = command(
        &mut a,
        &mut ops,
        Command::CreatePins(pins::Create {
            owner: pins::Owner::Profile(LocalProfileId::new(profile).unwrap()),
            scope_generation: generation,
            entries: vec![pins::NewPin {
                panes: Vec::new(),
                title: "plain".into(),
                url: UrlInput::Serialized("https://plain.test/".into()),
                partner: None,
                layout: None,
            }],
            index: Some(0),
        }),
        5_000_000,
    ) else {
        panic!("pin create")
    };
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    let plain = identity_of(&a, 4, ids[0].as_str());
    let decisions = (
        deletion_decisions(&a, &plain),
        deletion_decisions(&b, &plain),
    );
    let sent = tombstones_sent(&server, &plain);
    server.tombstone(&tag(&plain));
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    for st in [&a, &b] {
        assert!(!summary_rows(st).iter().any(|r| r.1 == "plain"), "removed");
    }
    assert_eq!(
        (
            deletion_decisions(&a, &plain),
            deletion_decisions(&b, &plain)
        ),
        decisions
    );
    assert_eq!(
        tombstones_sent(&server, &plain),
        sent,
        "nothing is published"
    );
}

#[path = "data_sync_accept_rg212_tests.rs"]
mod rg212;
#[path = "data_sync_accept_rg28b_tests.rs"]
mod rg28b;

#[path = "data_sync_accept_rg215_tests.rs"]
mod rg215;
