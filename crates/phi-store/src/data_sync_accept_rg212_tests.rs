//! M4 review fixes (2026-11-10, branch `m4-fix-rg212`): a late joiner's
//! LJ-1 tag-only partner death identified from a dormant copy's split
//! reference (review R-g2-9), and the late-death edit-wins reference (review
//! R-g2-12). Synthetic service and temporary Stores only.
use super::*;

fn fixtures(seed: u8) -> [Fixture; 3] {
    let fixtures = [
        Fixture::new_replica("account", [seed; 16]),
        Fixture::new_replica("account", [seed + 1; 16]),
        Fixture::new_replica("account", [seed + 2; 16]),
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
    fixtures
}
/// Every recorded partner wait of `store` is death-matched.
fn waits_matched(store: &Store<'_, '_>) -> (usize, usize) {
    let waiting: i64 = store
        .db
        .query_row(
            "SELECT count(*) FROM entity_cursors WHERE kind=4 AND pending_partner_lineage IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    (
        usize::try_from(waiting).unwrap(),
        replica::death_matched_waits(store).len(),
    )
}

/// Review R-g2-9: B initiates App to Profile and publishes the choice; a peer
/// tombstones the App half `rv pin 1` before either replica applies; A and B
/// apply and settle. C joins afterwards and holds the half's death only as an
/// LJ-1 tag-only record. Since R-g3-7 page size never changes the outcome:
/// every entry that precedes the choice in server order lands under C's
/// still-actual App scope first, so C claims the App survivor and converts it
/// at both page sizes (before R-g3-7 large pages parked it as a dormant copy,
/// whose split reference then identified the death). With `late_edit`, A's
/// edit of the survivor, dispatched before the choice and lost, reaches the
/// service after the choice and merges into C's copy as a late update. Either
/// way C's waits death-match exactly like A's and B's, the three replicas reach
/// the strict fixed point, and C's next choice (Profile to App) meets its
/// retained App backup as the documented retained-target scope case.
#[test]
fn rg212_late_joiner_identifies_the_death_from_a_dormant_split_reference() {
    for (limit, late_edit) in [(25, false), (1, false), (25, true), (1, true)] {
        let ctx = format!("limit={limit} late_edit={late_edit}");
        let [fa, fb, fc] = &fixtures(181);
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut lc = locking::AccountLock::acquire(&fc.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut cc = ControlStore::open(&mut lc, &fc.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let mut c = Store::open(&mut cc, &fc.path).unwrap();
        let ka = replica::initialize(&mut a, 201);
        let kb = replica::initialize(&mut b, 202);
        let kc = replica::initialize(&mut c, 203);
        let mut server = Service::default();
        server.seed_profile(&a);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        let mut ops = Operations::default();
        let ids = create_pins(&mut a, &mut ops, "rv", 1_000_020);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
        let app0 = identity_of(&a, 4, ids[0].as_str());
        let app1 = identity_of(&a, 4, ids[1].as_str());
        if late_edit {
            // A edits the survivor and dispatches it; the request is lost.
            use crate::data::sync::publish::Preparation;
            let out = command(
                &mut a,
                &mut ops,
                Command::EditPin(pins::Edit {
                    id: ids[0].clone(),
                    owner: pins::Owner::App,
                    scope_generation: gen0(),
                    title: Some("late App edit".into()),
                    url: None,
                }),
                1_500_000,
            );
            assert!(matches!(out, Outcome::Changed(_)), "{ctx}: {out:?}");
            let h = replica::pull(&mut a, &ka, &server, limit);
            let prepared = match a.prepare_sync_next(a.token(), &h, ops.next(), &ka).unwrap() {
                Preparation::Ready(p) => p,
                other => panic!("{ctx}: {other:?}"),
            };
            drop(a.issue_sync_commit(a.token(), prepared, &ka).unwrap());
            drop(h);
        }
        change_scope(&mut b, &mut ops);
        replica::round(&mut b, &kb, &mut server, &mut ops, limit);
        let decision: i64 = server
            .rows
            .values()
            .filter(|r| r.kind == commits::Kind::Settings)
            .map(|r| r.version as i64)
            .max()
            .unwrap();
        server.tombstone(&tag(&app1));
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        for _ in 0..6 {
            replica::round(&mut c, &kc, &mut server, &mut ops, limit);
            wake(&mut c, Trigger::Wake);
        }
        if late_edit {
            let edit = server.rows.get(&tag(&app0)).unwrap().version as i64;
            assert!(edit > decision, "{ctx}: the edit follows the decision");
        }
        let parked = crate::data::pins::dormant::count(&c.db).unwrap() > 0;
        // Since R-g3-7 C lands the survivor's pre-decision version under its
        // still-actual App scope at both page sizes and converts it; a later
        // App edit then merges as an ordinary late update. Nothing parks.
        assert!(!parked, "{ctx}: page size never decides parking");
        assert_eq!(
            c.db.query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE reason=5 AND disposition=3",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0,
            "{ctx}: no tag-only death stays held"
        );
        let dormant: &[(usize, &[u8])] = if parked { &[(2, app0.as_slice())] } else { &[] };
        replica::settle_waiting(
            &mut [&mut a, &mut b, &mut c],
            &[&ka, &kb, &kc],
            &[2, 0, 1],
            &mut server,
            &mut ops,
            limit,
            replica::Waits {
                dormant_copies: dormant,
                ..Default::default()
            },
        );
        for (st, who) in [(&a, "A"), (&b, "B"), (&c, "C")] {
            let (waiting, matched) = waits_matched(st);
            assert!(waiting > 0, "{ctx} {who}");
            assert_eq!(matched, waiting, "{ctx} {who}: every wait is death-matched");
        }
        drop(c);
        let mut c = Store::open(&mut cc, &fc.path).unwrap();
        assert_eq!(
            wake(&mut c, Trigger::ExplicitRetry),
            Progress::Stable,
            "{ctx}"
        );
        // C's next choice: Profile to App.
        let state = c.inspect_pin_scope(c.token()).unwrap().unwrap();
        let out = command(
            &mut c,
            &mut ops,
            Command::ChangePinScope(pins::scope::ChangeScope {
                source: state.actual,
                target: pins::Scope::App,
                generation: state.generation,
                preferred_profile: None,
                preferred_space: None,
            }),
            6_000_000,
        );
        assert!(
            matches!(out, Outcome::PinScopeRequested { .. }),
            "{ctx}: {out:?}"
        );
        let mut last = None;
        for _ in 0..4 {
            let p = wake(&mut c, Trigger::Wake);
            if !matches!(p, Progress::Waiting(_)) {
                last = Some(p);
                break;
            }
            replica::round(&mut c, &kc, &mut server, &mut ops, limit);
        }
        // Without a backup (the survivor parked) the return applies; with the
        // converted App backup it meets it: the documented retained-target
        // scope case, reported once as `RepairRequired`.
        if parked {
            assert!(
                matches!(last, Some(Progress::Applied { .. })),
                "{ctx}: {last:?}"
            );
        } else {
            assert!(
                matches!(last, Some(Progress::RepairRequired { .. })),
                "{ctx}: {last:?}"
            );
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Late {
    /// No peer edit (control).
    Control,
    /// B publishes an edit of the App half before A converts; A merges it
    /// into its copy as a late update after converting.
    Published,
    /// COV2-2 shape: B's edit request is dispatched and lost before A
    /// converts; B's exact retry reaches the service after A published its
    /// copies; A merges it as a late update.
    LostRequest,
    /// B's lost edit is retried after A published, and A receives it in the
    /// same pull as the death: never merged into the copy.
    SamePage,
    /// Control, with the propagation step failing once after the death page
    /// committed and a restart before the next round.
    Restart,
    /// Control, with the step failing once and the next round's empty pull
    /// propagating the deferred candidate.
    EmptyPull,
}

fn copy_of(store: &Store<'_, '_>, source: &[u8]) -> Vec<u8> {
    let lineage = phi_core::pin_identity::Key::decode(source)
        .unwrap()
        .lineage()
        .to_owned();
    store
        .db
        .query_row(
            "SELECT c.identity FROM entity_cursors c JOIN tab_rows t ON t.local_id=c.local_claim WHERE c.kind=4 AND t.row_kind=3 AND t.pin_owner_kind=1 AND t.pin_lineage=?",
            [lineage.as_bytes()],
            |r| r.get(0),
        )
        .unwrap()
}
fn copy_title(store: &Store<'_, '_>, source: &[u8]) -> Option<String> {
    let lineage = phi_core::pin_identity::Key::decode(source)
        .unwrap()
        .lineage()
        .to_owned();
    store
        .db
        .query_row(
            "SELECT title FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1 AND pin_lineage=?",
            [lineage.as_bytes()],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
}

fn late(shape: Late, limit: usize) {
    use crate::data::sync::publish::Preparation;
    let ctx = format!("{shape:?} limit={limit}");
    let [fa, fb, fc] = &fixtures(211);
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut lc = locking::AccountLock::acquire(&fc.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut cc = ControlStore::open(&mut lc, &fc.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let mut c = Store::open(&mut cc, &fc.path).unwrap();
    let ka = replica::initialize(&mut a, 221);
    let kb = replica::initialize(&mut b, 222);
    let kc = replica::initialize(&mut c, 223);
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    let ids = create_pins(&mut a, &mut ops, "rv", 1_000_020);
    replica::settle_all(
        &mut [&mut a, &mut b, &mut c],
        &[&ka, &kb, &kc],
        &[0, 1, 2],
        &mut server,
        &mut ops,
        25,
    );
    let app1 = identity_of(&a, 4, ids[1].as_str());
    let edited = matches!(shape, Late::Published | Late::LostRequest | Late::SamePage);
    let mut lost = None;
    if edited {
        let row = claim(&b, 4, &app1);
        let out = command(
            &mut b,
            &mut ops,
            Command::EditPin(pins::Edit {
                id: LocalTabId::new(row).unwrap(),
                owner: pins::Owner::App,
                scope_generation: gen0(),
                title: Some("peer edit of pin 1".into()),
                url: None,
            }),
            3_000_000,
        );
        assert!(matches!(out, Outcome::Changed(_)), "{ctx}: {out:?}");
        if shape == Late::Published {
            for _ in 0..2 {
                replica::round(&mut b, &kb, &mut server, &mut ops, limit);
            }
        } else {
            // Dispatched; the request never reaches the service.
            let h = replica::pull(&mut b, &kb, &server, limit);
            let prepared = match b.prepare_sync_next(b.token(), &h, ops.next(), &kb).unwrap() {
                Preparation::Ready(p) => p,
                other => panic!("{ctx}: {other:?}"),
            };
            let attempt = b.issue_sync_commit(b.token(), prepared, &kb).unwrap();
            lost = Some((attempt.device_id().to_owned(), attempt.body().to_vec()));
            drop(attempt);
            drop(h);
        }
    }
    // A converts without having pulled the edit, then publishes its copies.
    change_scope(&mut a, &mut ops);
    assert!(
        matches!(wake(&mut a, Trigger::Wake), Progress::Applied { .. }),
        "{ctx}"
    );
    for _ in 0..6 {
        replica::round(&mut a, &ka, &mut server, &mut ops, limit);
    }
    let copy1 = copy_of(&a, &app1);
    match shape {
        Late::LostRequest | Late::SamePage => {
            // B's request owner settles it with the exact bytes.
            let h = replica::pull(&mut b, &kb, &server, limit);
            let retry = match b.prepare_sync_next(b.token(), &h, ops.next(), &kb).unwrap() {
                Preparation::Ready(p) => b.issue_sync_commit(b.token(), p, &kb).unwrap(),
                other => panic!("{ctx}: expected the exact retry, got {other:?}"),
            };
            assert_eq!(retry.body(), lost.as_ref().unwrap().1.as_slice(), "{ctx}");
            let reply = server.commit(retry.device_id(), retry.body());
            match replica::accept(&mut b, retry, &reply) {
                crate::data::sync::publish::Progress::Accepted => {}
                crate::data::sync::publish::Progress::PullRequired => {
                    replica::pull_remaining(&mut b, &h, &kb, &server, limit)
                }
                other => panic!("{ctx}: {other:?}"),
            }
        }
        _ => {}
    }
    if matches!(shape, Late::Published | Late::LostRequest) {
        for _ in 0..2 {
            replica::round(&mut a, &ka, &mut server, &mut ops, limit);
        }
        assert_eq!(
            copy_title(&a, &app1).as_deref(),
            Some("peer edit of pin 1"),
            "{ctx}: the late update merged into the copy"
        );
    }
    server.tombstone(&tag(&app1));
    if matches!(shape, Late::Restart | Late::EmptyPull) {
        a.failure = Some(crate::data::tests::Failure::LateDeathPropagation);
        let mut failed = false;
        for _ in 0..8 {
            match replica::first_pull(&mut a, &ka, &server, limit) {
                Err(Error::Storage(None)) => {
                    failed = true;
                    break;
                }
                Ok(_) => continue,
                Err(e) => panic!("{ctx}: {e:?}"),
            }
        }
        assert!(
            failed,
            "{ctx}: the step fails after the death page committed"
        );
        a.failure = None;
        assert_eq!(deletion_decisions(&a, &copy1), 0, "{ctx}");
        if shape == Late::Restart {
            drop(a);
            a = Store::open(&mut ca, &fa.path).unwrap();
            assert_eq!(deletion_decisions(&a, &copy1), 0, "{ctx}: reopen");
            assert_eq!(wake(&mut a, Trigger::Wake), Progress::Stable, "{ctx}");
            assert_eq!(
                deletion_decisions(&a, &copy1),
                0,
                "{ctx}: a stable Wake without the domain key does not propagate"
            );
        }
        // The next round's pull brings nothing new for A; the step runs.
        let before = server.deliveries.len();
        drop(replica::pull(&mut a, &ka, &server, limit));
        assert_eq!(server.deliveries.len(), before, "{ctx}");
        assert_eq!(deletion_decisions(&a, &copy1), 1, "{ctx}: propagated once");
    }
    replica::settle_all(
        &mut [&mut a, &mut b, &mut c],
        &[&ka, &kb, &kc],
        &[0, 1, 2],
        &mut server,
        &mut ops,
        limit,
    );
    assert_eq!(
        deletion_decisions(&a, &copy1),
        1,
        "{ctx}: exactly one decision"
    );
    assert_eq!(
        tombstones_sent(&server, &copy1),
        1,
        "{ctx}: exactly one tombstone"
    );
    assert!(
        server.rows.get(&tag(&copy1)).is_some_and(|r| r.deleted),
        "{ctx}"
    );
    for (st, who) in [(&a, "A"), (&b, "B"), (&c, "C")] {
        let s = st.inspect_pin_scope(st.token()).unwrap().unwrap();
        assert_eq!(s.actual, pins::Scope::Profile, "{ctx} {who}");
        assert!(s.pending.is_none(), "{ctx} {who}");
        assert_eq!(copy_title(st, &app1), None, "{ctx} {who}: the copy is gone");
        let (waiting, matched) = waits_matched(st);
        assert_eq!(matched, waiting, "{ctx} {who}");
    }
}

/// Review R-g2-12: B's ordinary edit of the App half, published before A
/// converts, merges into A's copy as a late update; a peer then tombstones
/// the App half. The edit-wins reference is the latest source version A
/// received (that edit), so the merged edit does not win: one decision, one
/// tombstone, and all three replicas reach the strict fixed point.
#[test]
fn rg212_merged_peer_edit_does_not_block_the_late_death() {
    for limit in [25, 1] {
        late(Late::Published, limit);
    }
}
/// The same with the COV2-2 lost-request shape of the late update.
#[test]
fn rg212_merged_lost_request_edit_does_not_block_the_late_death() {
    for limit in [25, 1] {
        late(Late::LostRequest, limit);
    }
}
/// The edit arrives with the death (never merged into the copy): the death
/// wins.
#[test]
fn rg212_edit_received_with_the_death_does_not_block_it() {
    for limit in [25, 1] {
        late(Late::SamePage, limit);
    }
}
/// Control without any edit.
#[test]
fn rg212_late_death_without_an_edit_propagates() {
    for limit in [25, 1] {
        late(Late::Control, limit);
    }
}
/// A restart between the death page's commit and the next round: a stable
/// Wake does not propagate (it has no domain key); the next round does,
/// exactly once.
#[test]
fn rg212_restart_before_the_next_round_propagates_once() {
    for limit in [25, 1] {
        late(Late::Restart, limit);
    }
}
/// A deferred candidate propagates in a round whose pull brings no new page.
#[test]
fn rg212_empty_pull_propagates_a_deferred_candidate() {
    for limit in [25, 1] {
        late(Late::EmptyPull, limit);
    }
}
