//! M4 review fix R-g3-7 (2026-11-11, branch `m4-fix-rg37`): a late joiner
//! that receives the account's Profile choice, the converted copies and an App
//! survivor whose partner is dead in one batched page lands the same state as
//! with single-entry pages. Synthetic service and temporary Stores only.
use super::*;
use crate::data::pin_scope::follower::{Progress, Trigger};

fn choose(store: &mut Store<'_, '_>, ops: &mut Operations, target: pins::Scope, wall: i64) {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let out = command(
        store,
        ops,
        Command::ChangePinScope(pins::scope::ChangeScope {
            source: state.actual,
            target,
            generation: state.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
        wall,
    );
    assert!(matches!(out, Outcome::PinScopeRequested { .. }), "{out:?}");
}
fn wake(store: &mut Store<'_, '_>) -> Progress {
    store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap()
}
/// Server ID, version and payload, claim presence and recorded wait.
type CursorState = (Option<String>, i64, Option<Vec<u8>>, bool, Option<Vec<u8>>);
/// The survivor's cursor as the strict equality compares it, plus its claim
/// and recorded wait.
fn survivor_cursor(store: &Store<'_, '_>, identity: &[u8]) -> CursorState {
    store
        .db
        .query_row(
            "SELECT server_id,server_version,server_payload,local_claim IS NOT NULL,pending_partner_lineage FROM entity_cursors WHERE kind=4 AND identity=?",
            [identity],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap()
}
fn held(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM unreadable_arrivals WHERE disposition IN(0,3,8)",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

/// Review R-g3-7: A, B and C hold an App split pair; A deletes it and C's
/// offline edit revives one half, whose partner stays dead; A chooses Profile
/// and B and C adopt; then D joins. D receives the Profile choice, the
/// converted copies and the survivor's latest version together when its pages
/// are large. The entries that precede the choice in server order land under
/// D's still-actual App scope first, as with single-entry pages, so at both
/// page sizes D ends with the claimed App backup and its cursor equal to its
/// peers', an empty held ledger and no dormant copy, and the four replicas
/// reach the strict fixed point with no listed wait. `early` lets D join after
/// the deaths and before C's revival is published. D's next choice (Profile
/// to App) then meets its retained App backup as the documented
/// retained-target case, at both page sizes.
fn late_joiner(limit: usize, early: bool) {
    let ctx = format!("limit={limit} early={early}");
    three_replicas!(fa, fb, fc, la, lb, lc, ca, cb, cc, 151);
    fourth!(fd, ld, cd, 154);
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let mut c = Store::open(&mut cc, &fc.path).unwrap();
    let mut d = Store::open(&mut cd, &fd.path).unwrap();
    let ka = replica::initialize(&mut a, 155);
    let kb = replica::initialize(&mut b, 156);
    let kc = replica::initialize(&mut c, 157);
    let kd = replica::initialize(&mut d, 158);
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    let ids = create_pins(&mut a, &mut ops, "ljc", 1_000_020);
    replica::settle_all(
        &mut [&mut a, &mut b, &mut c],
        &[&ka, &kb, &kc],
        &[0, 1, 2],
        &mut server,
        &mut ops,
        limit,
    );
    let revived = identity_of(&a, 4, ids[0].as_str());
    let c_rev = claim(&c, 4, &revived);
    edit_pin(&mut c, &mut ops, &c_rev, "pin revived by C", 3_000_501);
    command(
        &mut a,
        &mut ops,
        Command::DeletePin(pins::Delete {
            only_this_pane: false,
            id: ids[0].clone(),
            owner: pins::Owner::App,
            scope_generation: gen0(),
        }),
        3_000_101,
    );
    if early {
        // The deaths reach the service; D joins before C's revival does.
        replica::round(&mut a, &ka, &mut server, &mut ops, limit);
        for _ in 0..3 {
            replica::round(&mut d, &kd, &mut server, &mut ops, limit);
        }
    }
    replica::settle_all(
        &mut [&mut a, &mut b, &mut c],
        &[&ka, &kb, &kc],
        &[2, 0, 1],
        &mut server,
        &mut ops,
        limit,
    );
    choose(&mut a, &mut ops, pins::Scope::Profile, 4_000_000);
    replica::settle_all(
        &mut [&mut a, &mut b, &mut c],
        &[&ka, &kb, &kc],
        &[0, 1, 2],
        &mut server,
        &mut ops,
        limit,
    );
    for _ in 0..6 {
        replica::round(&mut d, &kd, &mut server, &mut ops, limit);
        wake(&mut d);
    }
    replica::settle_all(
        &mut [&mut a, &mut b, &mut c, &mut d],
        &[&ka, &kb, &kc, &kd],
        &[3, 0, 1, 2],
        &mut server,
        &mut ops,
        limit,
    );
    assert_eq!(held(&d), 0, "{ctx}: D's held ledger is empty");
    assert_eq!(
        crate::data::pins::dormant::count(&d.db).unwrap(),
        0,
        "{ctx}: no dormant copy"
    );
    let reference = survivor_cursor(&a, &revived);
    assert!(reference.3, "{ctx}: A's App backup is claimed");
    for (st, who) in [(&b, "B"), (&c, "C"), (&d, "D")] {
        assert_eq!(
            survivor_cursor(st, &revived),
            reference,
            "{ctx} {who}: backup cursor"
        );
    }
    drop(d);
    let mut d = Store::open(&mut cd, &fd.path).unwrap();
    assert_eq!(wake(&mut d), Progress::Stable, "{ctx}");
    choose(&mut d, &mut ops, pins::Scope::App, 6_000_000);
    let mut last = None;
    for _ in 0..4 {
        let p = wake(&mut d);
        if !matches!(p, Progress::Waiting(_)) {
            last = Some(p);
            break;
        }
        replica::round(&mut d, &kd, &mut server, &mut ops, limit);
    }
    // Like its peers, D holds the converted App backup, so the return to App
    // meets it: the documented retained-target scope case, at both page sizes.
    assert!(
        matches!(last, Some(Progress::RepairRequired { .. })),
        "{ctx}: D's next choice: {last:?}"
    );
    let _ = (la, lb, lc, ld);
}

#[test]
fn rg37_late_joiner_lands_the_survivor_at_both_page_sizes() {
    for limit in [25, 1] {
        late_joiner(limit, false);
    }
}
#[test]
fn rg37_late_joiner_that_joined_before_the_revival_lands_it_at_both_page_sizes() {
    for limit in [25, 1] {
        late_joiner(limit, true);
    }
}
