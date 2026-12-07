//! M4 review fixes (2026-11-11, branch `m4-fix-rg215`): late deaths of
//! converted Pins when several replicas converted before the death (review
//! R-g2-15), when a whole-unit deletion meets a winning copy edit (review
//! R-g2-16), and the R-g2-9 dormant identification schedule. Synthetic service
//! and temporary Stores only.
use super::*;
use crate::data::sync::publish::{self as publication, Preparation};

#[derive(Clone, Copy, Debug)]
pub(super) struct Run {
    /// A converts first (else B).
    pub a_initiates: bool,
    /// After the death, A runs its round first (else B).
    pub a_propagates_first: bool,
    /// Both App halves die (else only `pin 1`).
    pub whole_unit: bool,
    /// The followers are woken after each post-death round.
    pub wakes: bool,
    /// The peer renames the converted copy of `pin 1` before the death.
    pub copy_edit: bool,
    /// The deletion comes from D, which has not adopted: D deletes the pair
    /// while still in App scope, its request is lost and retried after the
    /// choice (else the service tombstones the halves).
    pub device_deletion: bool,
    /// D edits the App survivor `pin 0` before learning of the choice; the
    /// request is lost and retried after it (R-g2-9 schedule).
    pub survivor_late_edit: bool,
    /// A fresh replica C joins at the end.
    pub joiner: bool,
    /// B returns to App after the settle.
    pub b_returns: bool,
    pub limit: usize,
}

fn prep(f: &Fixture) {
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
fn row_of(store: &Store<'_, '_>, owner_kind: i64, lineage: &str) -> (String, String) {
    store
        .db
        .query_row(
            "SELECT local_id,coalesce(pin_owner_id,'') FROM tab_rows WHERE row_kind=3 AND pin_dormant=0 AND pin_owner_kind=? AND pin_lineage=?",
            rusqlite::params![owner_kind, lineage.as_bytes()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}
fn has_row(store: &Store<'_, '_>, owner_kind: i64, lineage: &str) -> bool {
    store
        .db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=? AND pin_lineage=?)",
            rusqlite::params![owner_kind, lineage.as_bytes()],
            |r| r.get(0),
        )
        .unwrap()
}
fn edit(
    store: &mut Store<'_, '_>,
    ops: &mut Operations,
    owner_kind: i64,
    lineage: &str,
    title: &str,
    wall: i64,
) {
    let (id, owner_id) = row_of(store, owner_kind, lineage);
    let owner = if owner_kind == 0 {
        pins::Owner::App
    } else {
        pins::Owner::Profile(LocalProfileId::new(owner_id).unwrap())
    };
    let generation = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .generation;
    let out = command(
        store,
        ops,
        Command::EditPin(pins::Edit {
            id: LocalTabId::new(id).unwrap(),
            owner,
            scope_generation: generation,
            title: Some(title.into()),
            url: None,
        }),
        wall,
    );
    assert!(matches!(out, Outcome::Changed(_)), "{out:?}");
}
/// Dispatch the next request and lose it: the service never sees it.
fn dispatch_lost(
    store: &mut Store<'_, '_>,
    k: &DevicePrivateKey,
    server: &Service,
    ops: &mut Operations,
    limit: usize,
) -> Vec<u8> {
    let h = replica::pull(store, k, server, limit);
    for _ in 0..16 {
        match store
            .prepare_sync_next(store.token(), &h, ops.next(), k)
            .unwrap()
        {
            Preparation::Ready(p) => {
                return store
                    .issue_sync_commit(store.token(), p, k)
                    .unwrap()
                    .body()
                    .to_vec();
            }
            Preparation::Blocked(publication::Block::MetadataPending) => continue,
            other => panic!("{other:?}"),
        }
    }
    panic!("no request")
}
/// The request owner settles the lost request with its exact bytes.
fn retry(
    store: &mut Store<'_, '_>,
    k: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
    exact: &[u8],
    limit: usize,
) {
    let h = replica::pull(store, k, server, limit);
    let attempt = match store
        .prepare_sync_next(store.token(), &h, ops.next(), k)
        .unwrap()
    {
        Preparation::Ready(p) => store.issue_sync_commit(store.token(), p, k).unwrap(),
        other => panic!("expected the exact retry, got {other:?}"),
    };
    assert_eq!(attempt.body(), exact, "exact retry bytes");
    let reply = server.commit(attempt.device_id(), attempt.body());
    match replica::accept(store, attempt, &reply) {
        publication::Progress::Accepted => {}
        publication::Progress::PullRequired => replica::pull_remaining(store, &h, k, server, limit),
        other => panic!("{other:?}"),
    }
}
/// Held work: raw live input and unmatched deaths, except the LJ-1 tag-only
/// records of identities this replica never held (allowed at the fixed point).
fn held(store: &Store<'_, '_>) -> i64 {
    let tags = replica::late_joiner_records(store);
    let rows: Vec<(String, i64, i64)> = store
        .db
        .prepare("SELECT tag_hash,reason,disposition FROM unreadable_arrivals WHERE disposition IN(0,3,8)")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    rows.iter()
        .filter(|(tag, reason, disposition)| {
            !(*reason == 5 && *disposition == 3 && tags.contains_key(tag))
        })
        .count() as i64
}
fn scope_of(store: &Store<'_, '_>) -> (pins::Scope, bool) {
    let s = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    (s.actual, s.pending.is_some())
}

/// What a run ends with, for the caller's assertions.
pub(super) struct Outcome4 {
    pub dead_backup_retired: Vec<bool>,
    pub held: Vec<i64>,
    pub waits_matched: Vec<bool>,
    pub edited_copy: Vec<bool>,
    pub other_copy: Vec<bool>,
    pub parked: bool,
    pub b_return: Option<Progress>,
    pub after_return: Vec<(pins::Scope, bool)>,
}

/// A creates an App split pair, A, B and D settle (B and D receive it from A).
/// The initiator converts and publishes its copies; the other of A and B
/// adopts and converts too, both before the death. Then `pin 1` (or the whole
/// unit) dies, every replica runs rounds in the given order, a fresh joiner may
/// follow, and the four replicas settle strictly.
pub(super) fn run(o: Run) -> Outcome4 {
    let ctx = format!("{o:?}");
    let fs: Vec<Fixture> = (0..4)
        .map(|i| Fixture::new_replica("account", [231 + i as u8; 16]))
        .collect();
    for f in &fs {
        prep(f);
    }
    let mut locks: Vec<_> = fs
        .iter()
        .map(|f| locking::AccountLock::acquire(&f.dir).unwrap())
        .collect();
    let mut controls: Vec<_> = locks
        .iter_mut()
        .zip(&fs)
        .map(|(l, f)| ControlStore::open(l, &f.identity).unwrap())
        .collect();
    let mut it = controls.iter_mut().zip(&fs);
    let (ca, fa) = it.next().unwrap();
    let (cb, fb) = it.next().unwrap();
    let (cd, fd) = it.next().unwrap();
    let (cc, fc) = it.next().unwrap();
    let mut a = Store::open(ca, &fa.path).unwrap();
    let mut b = Store::open(cb, &fb.path).unwrap();
    let mut d = Store::open(cd, &fd.path).unwrap();
    let mut c = Store::open(cc, &fc.path).unwrap();
    let ka = replica::initialize(&mut a, 241);
    let kb = replica::initialize(&mut b, 242);
    let kd = replica::initialize(&mut d, 243);
    let kc = replica::initialize(&mut c, 244);
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    let ids = create_pins(&mut a, &mut ops, "rv", 1_000_020);
    replica::settle_all(
        &mut [&mut a, &mut b, &mut d],
        &[&ka, &kb, &kd],
        &[0, 1, 2],
        &mut server,
        &mut ops,
        25,
    );
    let app0 = identity_of(&a, 4, ids[0].as_str());
    let app1 = identity_of(&a, 4, ids[1].as_str());
    let l0 = phi_core::pin_identity::Key::decode(&app0)
        .unwrap()
        .lineage()
        .to_owned();
    let l1 = phi_core::pin_identity::Key::decode(&app1)
        .unwrap()
        .lineage()
        .to_owned();
    let mut lost = None;
    if o.device_deletion {
        let (id, _) = row_of(&d, 0, &l1);
        let out = command(
            &mut d,
            &mut ops,
            Command::DeletePin(pins::Delete {
                only_this_pane: false,
                id: LocalTabId::new(id).unwrap(),
                owner: pins::Owner::App,
                scope_generation: gen0(),
            }),
            7_000_000,
        );
        assert!(matches!(out, Outcome::Changed(_)), "{ctx}: {out:?}");
        lost = Some(dispatch_lost(&mut d, &kd, &server, &mut ops, o.limit));
    } else if o.survivor_late_edit {
        edit(&mut d, &mut ops, 0, &l0, "D late survivor edit", 9_000_000);
        lost = Some(dispatch_lost(&mut d, &kd, &server, &mut ops, o.limit));
    }
    {
        let (init, ki, peer, kp) = if o.a_initiates {
            (&mut a, &ka, &mut b, &kb)
        } else {
            (&mut b, &kb, &mut a, &ka)
        };
        change_scope(init, &mut ops);
        assert!(
            matches!(wake(init, Trigger::Wake), Progress::Applied { .. }),
            "{ctx}"
        );
        for _ in 0..6 {
            replica::round(init, ki, &mut server, &mut ops, o.limit);
        }
        for _ in 0..4 {
            replica::round(peer, kp, &mut server, &mut ops, o.limit);
            let _ = wake(peer, Trigger::Wake);
        }
        assert_eq!(
            scope_of(peer),
            (pins::Scope::Profile, false),
            "{ctx}: the peer converted before the death"
        );
        if o.copy_edit {
            edit(peer, &mut ops, 1, &l1, "edited copy", 8_000_000);
        }
        for _ in 0..3 {
            replica::round(peer, kp, &mut server, &mut ops, o.limit);
            replica::round(init, ki, &mut server, &mut ops, o.limit);
        }
    }
    if o.survivor_late_edit {
        let exact = lost.take().unwrap();
        drop(replica::pull(&mut d, &kd, &server, o.limit));
        retry(&mut d, &kd, &mut server, &mut ops, &exact, o.limit);
        for _ in 0..3 {
            replica::round(&mut a, &ka, &mut server, &mut ops, o.limit);
            replica::round(&mut b, &kb, &mut server, &mut ops, o.limit);
        }
    }
    if let Some(exact) = lost.take() {
        drop(replica::pull(&mut d, &kd, &server, o.limit));
        retry(&mut d, &kd, &mut server, &mut ops, &exact, o.limit);
    } else {
        server.tombstone(&tag(&app1));
        if o.whole_unit {
            server.tombstone(&tag(&app0));
        }
    }
    for _ in 0..6 {
        let order: [(&mut Store<'_, '_>, &DevicePrivateKey); 3] = if o.a_propagates_first {
            [(&mut a, &ka), (&mut b, &kb), (&mut d, &kd)]
        } else {
            [(&mut b, &kb), (&mut a, &ka), (&mut d, &kd)]
        };
        for (st, k) in order {
            replica::round(st, k, &mut server, &mut ops, o.limit);
            if o.wakes {
                let p = wake(st, Trigger::Wake);
                if let Progress::Waiting(w) = &p {
                    assert!(
                        !w.dependencies.contains(&Dependency::LocalRecovery),
                        "{ctx}: {p:?}"
                    );
                }
            }
        }
    }
    let mut parked = false;
    if o.joiner {
        for _ in 0..6 {
            replica::round(&mut c, &kc, &mut server, &mut ops, o.limit);
            let _ = wake(&mut c, Trigger::Wake);
        }
        parked = crate::data::pins::dormant::count(&c.db).unwrap() > 0;
    }
    let dormant_list = [(3usize, app0.as_slice())];
    let dormant: &[(usize, &[u8])] = if parked { &dormant_list } else { &[] };
    if o.joiner {
        replica::settle_waiting(
            &mut [&mut a, &mut b, &mut d, &mut c],
            &[&ka, &kb, &kd, &kc],
            &[0, 1, 2, 3],
            &mut server,
            &mut ops,
            o.limit,
            replica::Waits {
                dormant_copies: dormant,
                ..Default::default()
            },
        );
    } else {
        replica::settle_waiting(
            &mut [&mut a, &mut b, &mut d],
            &[&ka, &kb, &kd],
            &[0, 1, 2],
            &mut server,
            &mut ops,
            o.limit,
            replica::Waits::default(),
        );
    }
    let stores = [&a, &b, &d, &c];
    let n = if o.joiner { 4 } else { 3 };
    let waits_matched = stores[..n]
        .iter()
        .map(|st| {
            let waiting: i64 = st
                .db
                .query_row(
                    "SELECT count(*) FROM entity_cursors WHERE kind=4 AND pending_partner_lineage IS NOT NULL",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            usize::try_from(waiting).unwrap() == replica::death_matched_waits(st).len()
        })
        .collect();
    let mut out = Outcome4 {
        dead_backup_retired: stores[..n].iter().map(|st| !has_row(st, 0, &l1)).collect(),
        held: stores[..n].iter().map(|st| held(st)).collect(),
        waits_matched,
        edited_copy: stores[..n]
            .iter()
            .map(|st| {
                st.db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1 AND title='edited copy' AND split_partner IS NULL)",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap()
            })
            .collect(),
        other_copy: stores[..n].iter().map(|st| has_row(st, 1, &l0)).collect(),
        parked,
        b_return: None,
        after_return: vec![],
    };
    if o.b_returns {
        let st = b.inspect_pin_scope(b.token()).unwrap().unwrap();
        let requested = command(
            &mut b,
            &mut ops,
            Command::ChangePinScope(pins::scope::ChangeScope {
                source: st.actual,
                target: pins::Scope::App,
                generation: st.generation,
                preferred_profile: None,
                preferred_space: None,
            }),
            9_500_000,
        );
        assert!(
            matches!(requested, Outcome::PinScopeRequested { .. }),
            "{ctx}"
        );
        let mut last = None;
        for _ in 0..4 {
            let p = wake(&mut b, Trigger::ExplicitRetry);
            if !matches!(p, Progress::Waiting(_)) {
                last = Some(p);
                break;
            }
            replica::round(&mut b, &kb, &mut server, &mut ops, o.limit);
        }
        if matches!(last, Some(Progress::Applied { .. })) {
            replica::settle_all(
                &mut [&mut a, &mut b, &mut d],
                &[&ka, &kb, &kd],
                &[1, 0, 2],
                &mut server,
                &mut ops,
                o.limit,
            );
        }
        out.after_return = [&a, &b, &d].iter().map(|st| scope_of(st)).collect();
        out.b_return = last;
    }
    out
}

fn r15(
    a_initiates: bool,
    a_propagates_first: bool,
    whole_unit: bool,
    wakes: bool,
    limit: usize,
) -> Run {
    Run {
        a_initiates,
        a_propagates_first,
        whole_unit,
        wakes,
        copy_edit: false,
        device_deletion: false,
        survivor_late_edit: false,
        joiner: false,
        b_returns: false,
        limit,
    }
}
fn assert_r15(o: Run) {
    let ctx = format!("{o:?}");
    let out = run(o);
    assert!(
        out.dead_backup_retired.iter().all(|r| *r),
        "{ctx}: the dead App backup retired everywhere"
    );
    assert!(
        out.held.iter().all(|h| *h == 0),
        "{ctx}: held ledgers empty: {:?}",
        out.held
    );
    assert!(
        out.waits_matched.iter().all(|m| *m),
        "{ctx}: every wait death-matched"
    );
    assert!(!out.parked, "{ctx}");
    assert!(
        out.edited_copy.iter().all(|e| !*e),
        "{ctx}: no edit in this shape"
    );
    if o.whole_unit {
        assert!(
            out.other_copy.iter().all(|c| !*c),
            "{ctx}: no copy of the dead unit remains"
        );
    }
}

/// Review R-g2-15: A and B both converted the App split pair before `pin 1`
/// dies; the first replica to round after the death propagates (one decision,
/// one tombstone of its copy), so the other may receive that copy tombstone
/// before it lands the App death on its own claimed backup. Every order of
/// initiator and first propagator, single half and whole unit, at limits 25
/// and 1: the strict settle passes, the dead App backup is retired on every
/// replica, every held ledger is empty and every wait is death-matched.
#[test]
fn rg215_two_pre_death_converters_retire_the_dead_backup_in_any_order() {
    for limit in [25, 1] {
        for whole_unit in [false, true] {
            for a_initiates in [true, false] {
                for a_propagates_first in [true, false] {
                    assert_r15(r15(
                        a_initiates,
                        a_propagates_first,
                        whole_unit,
                        true,
                        limit,
                    ));
                }
            }
        }
    }
}
/// The same without any follower Wake after the death: only sync rounds land
/// the death and the propagation.
#[test]
fn rg215_two_pre_death_converters_without_wakes_retire_the_dead_backup() {
    for limit in [25, 1] {
        for whole_unit in [false, true] {
            for a_initiates in [true, false] {
                assert_r15(r15(a_initiates, !a_initiates, whole_unit, false, limit));
            }
        }
    }
}
/// B, a pre-death converter, then returns to App. With the whole unit dead it
/// holds no backup and the return applies on every replica. With one half dead
/// B keeps the survivor's App backup, so the return meets the documented
/// retained-target case (`RepairRequired`) instead of the former endless
/// `Waiting[]`.
#[test]
fn rg215_second_converter_returns_to_app_after_a_late_death() {
    for limit in [25, 1] {
        for whole_unit in [true, false] {
            let o = Run {
                b_returns: true,
                ..r15(true, true, whole_unit, true, limit)
            };
            let ctx = format!("{o:?}");
            let out = run(o);
            if whole_unit {
                assert!(
                    matches!(out.b_return, Some(Progress::Applied { .. })),
                    "{ctx}: {:?}",
                    out.b_return
                );
                assert!(
                    out.after_return
                        .iter()
                        .all(|s| *s == (pins::Scope::App, false)),
                    "{ctx}: {:?}",
                    out.after_return
                );
            } else {
                assert!(
                    matches!(out.b_return, Some(Progress::RepairRequired { .. })),
                    "{ctx}: {:?}",
                    out.b_return
                );
            }
        }
    }
}

/// Review R-g2-16: the peer renames the converted copy of `pin 1`, then the
/// whole App unit dies, either tombstoned by the service (W3) or deleted by
/// D, which had not adopted the choice: its request is lost and retried after
/// the decision. The renamed copy's edit wins, so it stays; the other copy is
/// propagated. Every replica, including a fresh joiner, lands exactly that:
/// the renamed copy as a single Pin (no physical partner, its reference to the
/// dead copy death-matched) and no other copy; no Wake reports
/// `LocalRecovery`, and the strict settle passes at limits 25 and 1.
#[test]
fn rg215_whole_unit_deletion_with_a_winning_copy_edit_dissolves_the_pair() {
    for limit in [25, 1] {
        for device_deletion in [false, true] {
            let o = Run {
                a_initiates: true,
                a_propagates_first: true,
                whole_unit: !device_deletion,
                wakes: true,
                copy_edit: true,
                device_deletion,
                survivor_late_edit: false,
                joiner: true,
                b_returns: false,
                limit,
            };
            let ctx = format!("{o:?}");
            let out = run(o);
            assert!(
                out.edited_copy.iter().all(|e| *e),
                "{ctx}: the winner is a single Pin everywhere: {:?}",
                out.edited_copy
            );
            assert!(
                out.other_copy.iter().all(|c| !*c),
                "{ctx}: the other copy is gone everywhere"
            );
            assert!(
                out.held.iter().all(|h| *h == 0),
                "{ctx}: held {:?}",
                out.held
            );
            assert!(out.waits_matched.iter().all(|m| *m), "{ctx}");
        }
    }
}

/// Review R-g2-9 reachability: D's App edit of the survivor `pin 0` is
/// dispatched before D learns of the choice and lost, then retried after it, so
/// the survivor's newest server version follows the decision. A fresh joiner C
/// therefore parks the survivor as a dormant copy and identifies the App
/// partner's tag-only death from its split reference: every wait on A, B, D and
/// C death-matches, nothing but C's dormant survivor is held, and the strict
/// settle passes at limits 25 and 1.
#[test]
fn rg215_late_joiner_identifies_the_death_from_a_dormant_survivor() {
    for limit in [25, 1] {
        let o = Run {
            a_initiates: true,
            a_propagates_first: true,
            whole_unit: false,
            wakes: true,
            copy_edit: false,
            device_deletion: false,
            survivor_late_edit: true,
            joiner: true,
            b_returns: false,
            limit,
        };
        let ctx = format!("{o:?}");
        let out = run(o);
        assert!(out.parked, "{ctx}: C parks the survivor as a dormant copy");
        // C's one held row is the parked survivor itself (raw live input the
        // strict settle lists as C's dormant copy); nothing else is held.
        assert_eq!(out.held, vec![0, 0, 0, 1], "{ctx}");
        assert!(
            out.waits_matched.iter().all(|m| *m),
            "{ctx}: {:?}",
            out.waits_matched
        );
        assert!(out.dead_backup_retired.iter().all(|r| *r), "{ctx}");
    }
}
