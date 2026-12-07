//! LJ-1 identification by a local split reference (review R-g3-5 follow-up,
//! 2026-11-04): a late joiner that holds a split partner's death only as a
//! tag-only record turns it into the ordinary deleted cursor once a local
//! survivor names the partner, so whole-scope conversions see form (a).
//! Synthetic service and temporary Stores only.
use super::*;
use crate::data::pin_scope::follower::{Dependency, Progress, Trigger};
use base64::Engine;

fn change_scope(store: &mut Store<'_, '_>, ops: &mut Operations, target: pins::Scope) {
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
        4_000_000,
    );
    assert!(matches!(out, Outcome::PinScopeRequested { .. }), "{out:?}");
}
/// Follow with `ExplicitRetry`; never `PartnerInput` or `LocalRecovery`.
fn follow(store: &mut Store<'_, '_>, ctx: &str) -> Progress {
    let p = store
        .follow_pin_scope_at(store.token(), 0, Trigger::ExplicitRetry, Some(date()))
        .unwrap();
    if let Progress::Waiting(w) = &p {
        assert!(
            !w.dependencies.contains(&Dependency::PartnerInput)
                && !w.dependencies.contains(&Dependency::LocalRecovery),
            "{ctx}: {w:?}"
        );
    }
    p
}
/// The deleted, unclaimed cursor of the identified partner: (server ID,
/// version, owner kind present).
fn identified(store: &Store<'_, '_>, key: &[u8]) -> Option<(String, i64, bool)> {
    store
        .db
        .query_row(
            "SELECT server_id,server_version,owner_uuid IS NOT NULL FROM entity_cursors WHERE kind=4 AND identity=? AND local_claim IS NULL AND deleted_at_ms IS NOT NULL AND server_payload IS NULL",
            [key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .unwrap()
}

/// One more replica with the fixture of `three_replicas`.
macro_rules! fourth {
    ($fd:ident, $ld:ident, $cd:ident, $base:expr) => {
        let $fd = Fixture::new_replica("account", [$base; 16]);
        {
            let db = $fd.connection();
            db.execute_batch(
                "DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'",
            )
            .unwrap();
            fixture_pin_scope(&db, 0).unwrap();
            let v = phi_core::wire::SettingValue {
                value: Some(Scalar::Bool(false)),
                ..Default::default()
            };
            db.execute("INSERT INTO setting_values(key,value_kind,bool_value,stamp,stamped_signature,applicability,adoption_state,revision) VALUES('PhiSelectionTintEnabled',1,0,0,?,0,0,0)", [phi_core::merge::value_signature(&v)]).unwrap();
            db.execute(
                "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
                [],
            )
            .unwrap();
        }
        let mut $ld = locking::AccountLock::acquire(&$fd.dir).unwrap();
        let mut $cd = ControlStore::open(&mut $ld, &$fd.identity).unwrap();
    };
}

/// The R-g3-5 scenario: A, B, C settle a claimed App split pair; C edits one
/// half offline; A deletes the pair; D joins after the deaths; C returns and
/// revives its half, whose partner stays dead. Binds the dead partner's
/// identity and tag, and the service rows before the deaths.
macro_rules! late_joiner {
    ($limit:expr, $base:expr, $fa:ident, $fb:ident, $fc:ident, $fd:ident, $ca:ident, $cb:ident, $cc:ident, $cd:ident, $a:ident, $b:ident, $c:ident, $d:ident, $ka:ident, $kb:ident, $kc:ident, $kd:ident, $server:ident, $ops:ident, $partner:ident, $partner_tag:ident, $before:ident, $settle_after_join:expr) => {
        three_replicas!($fa, $fb, $fc, la, lb, lc, $ca, $cb, $cc, $base);
        fourth!($fd, ld, $cd, $base + 3);
        let mut $a = Store::open(&mut $ca, &$fa.path).unwrap();
        let mut $b = Store::open(&mut $cb, &$fb.path).unwrap();
        let mut $c = Store::open(&mut $cc, &$fc.path).unwrap();
        let mut $d = Store::open(&mut $cd, &$fd.path).unwrap();
        let $ka = replica::initialize(&mut $a, $base + 4);
        let $kb = replica::initialize(&mut $b, $base + 5);
        let $kc = replica::initialize(&mut $c, $base + 6);
        let $kd = replica::initialize(&mut $d, $base + 7);
        let mut $server = Service::default();
        $server.seed_profile(&$a);
        $server.seed(commits::Kind::Space, &bookmark_tests::space());
        let mut $ops = Operations::default();
        let pins_a = create_pins(&mut $a, &mut $ops, "lj3", 1_000_020);
        replica::settle_all(
            &mut [&mut $a, &mut $b, &mut $c],
            &[&$ka, &$kb, &$kc],
            &[0, 1, 2],
            &mut $server,
            &mut $ops,
            $limit,
        );
        let revived = identity_of(&$a, 4, pins_a[0].as_str());
        let $partner = identity_of(&$a, 4, pins_a[1].as_str());
        let $partner_tag = replica::tag_of(4, &$partner);
        let $before = $server.rows.clone();
        let c_local = claim(&$c, 4, &revived);
        edit_pin(&mut $c, &mut $ops, &c_local, "revived by C", 3_000_501);
        let out = command(
            &mut $a,
            &mut $ops,
            Command::DeletePin(pins::Delete {
                only_this_pane: false,
                id: pins_a[0].clone(),
                owner: pins::Owner::App,
                scope_generation: gen0(),
            }),
            3_000_101,
        );
        assert!(matches!(out, Outcome::Changed(_)));
        replica::settle_all(
            &mut [&mut $a, &mut $b, &mut $d],
            &[&$ka, &$kb, &$kd],
            &[0, 1, 2],
            &mut $server,
            &mut $ops,
            $limit,
        );
        assert!(replica::late_joiner_records(&$d).contains_key(&$partner_tag));
        if $settle_after_join {
            replica::settle_all(
                &mut [&mut $a, &mut $b, &mut $c, &mut $d],
                &[&$ka, &$kb, &$kc, &$kd],
                &[2, 0, 1, 3],
                &mut $server,
                &mut $ops,
                $limit,
            );
        }
    };
}

/// Pin rows, Pin cursors, the raw ledger and tag-only records of a replica.
fn pin_state(fixture: &Fixture) -> Vec<String> {
    let db = fixture.connection();
    let mut out = Vec::new();
    for sql in [
        "SELECT * FROM tab_rows WHERE row_kind=3 ORDER BY local_id",
        "SELECT * FROM entity_cursors WHERE kind=4 ORDER BY identity",
        "SELECT * FROM unreadable_arrivals ORDER BY tag_hash,server_version",
        "SELECT * FROM unmatched_tombstones ORDER BY tag_hash",
    ] {
        let mut q = db.prepare(sql).unwrap();
        let n = q.column_count();
        out.extend(
            q.query_map([], |r| {
                Ok((0..n)
                    .map(|i| format!("{:?}", r.get_ref(i).unwrap()))
                    .collect::<Vec<_>>()
                    .join("|"))
            })
            .unwrap()
            .map(Result::unwrap),
        );
    }
    out
}

/// After the R-g3-5 scenario, D identifies the partner's death from its
/// survivor's split reference: the tag-only record becomes the ordinary
/// deleted, unclaimed cursor (the record's server ID and version, App owner).
/// D reopens, then a Profile choice converts all four replicas at the strict
/// fixed point: D chooses itself (A, B, C adopt) or A chooses (D adopts), in
/// two round orders, at limits 25 and 1. No follower reports `PartnerInput`
/// or `LocalRecovery`.
#[test]
fn lj3_late_joiner_converts_after_identifying_the_partner_death() {
    for limit in [25usize, 1] {
        for chooser in [3usize, 0] {
            for order in [[3usize, 0, 1, 2], [0, 1, 2, 3]] {
                let ctx = format!("limit={limit} chooser={chooser} order={order:?}");
                late_joiner!(
                    limit,
                    101,
                    fa,
                    fb,
                    fc,
                    fd,
                    ca,
                    cb,
                    cc,
                    cd,
                    a,
                    b,
                    c,
                    d,
                    ka,
                    kb,
                    kc,
                    kd,
                    server,
                    ops,
                    partner,
                    partner_tag,
                    before,
                    true
                );
                let record = &server.rows[&partner_tag];
                assert!(record.deleted);
                assert_eq!(
                    identified(&d, &partner),
                    Some((record.id.clone(), record.version as i64, true)),
                    "{ctx}: D holds the ordinary deleted cursor"
                );
                assert!(
                    !replica::late_joiner_records(&d).contains_key(&partner_tag),
                    "{ctx}"
                );
                assert_eq!(replica::death_matched_waits(&d).len(), 1, "{ctx}");
                // D reopens between the join and the choice.
                drop(d);
                let mut d = Store::open(&mut cd, &fd.path).unwrap();
                if chooser == 3 {
                    change_scope(&mut d, &mut ops, pins::Scope::Profile);
                } else {
                    change_scope(&mut a, &mut ops, pins::Scope::Profile);
                }
                for _ in 0..6 {
                    for &i in &order {
                        let (st, key) = match i {
                            0 => (&mut a, &ka),
                            1 => (&mut b, &kb),
                            2 => (&mut c, &kc),
                            _ => (&mut d, &kd),
                        };
                        replica::round(st, key, &mut server, &mut ops, limit);
                        follow(st, &ctx);
                    }
                }
                replica::settle_all(
                    &mut [&mut a, &mut b, &mut c, &mut d],
                    &[&ka, &kb, &kc, &kd],
                    &order,
                    &mut server,
                    &mut ops,
                    limit,
                );
                for st in [&a, &b, &c, &d] {
                    let scope = st.inspect_pin_scope(st.token()).unwrap().unwrap();
                    assert_eq!(scope.actual, pins::Scope::Profile, "{ctx}");
                    assert!(scope.pending.is_none(), "{ctx}");
                }
                let _ = (before, fa, fb, fc);
            }
        }
    }
}

/// The resurrection guard after identification: the service re-delivers the
/// dead partner's older live version to D (its marker rewound). The ordinary
/// cursor rule refuses it: nothing lands, nothing is republished, and the four
/// replicas settle strictly again.
#[test]
fn lj3_identified_death_refuses_an_older_live_version() {
    for limit in [25usize, 1] {
        let ctx = format!("limit={limit}");
        late_joiner!(
            limit,
            111,
            fa,
            fb,
            fc,
            fd,
            ca,
            cb,
            cc,
            cd,
            a,
            b,
            c,
            d,
            ka,
            kb,
            kc,
            kd,
            server,
            ops,
            partner,
            partner_tag,
            before,
            true
        );
        assert!(identified(&d, &partner).is_some(), "{ctx}");
        let old = before[&partner_tag].clone();
        assert!(!old.deleted);
        server
            .rows
            .insert(format!("{partner_tag}#stale"), old.clone());
        let rows = count(&d.db, "SELECT count(*) FROM tab_rows WHERE row_kind=3");
        drop(d);
        {
            let db = fd.connection();
            let marker = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(format!("v1|2000|{}", old.version as i64 - 1));
            db.execute(
                "UPDATE sync_state SET marker=? WHERE singleton=1",
                [marker.into_bytes()],
            )
            .unwrap();
        }
        let mut d = Store::open(&mut cd, &fd.path).unwrap();
        replica::round(&mut d, &kd, &mut server, &mut ops, limit);
        replica::round(&mut d, &kd, &mut server, &mut ops, limit);
        let ledger: Vec<i64> =
            d.db.prepare(
                "SELECT disposition FROM unreadable_arrivals WHERE tag_hash=? AND server_version=?",
            )
            .unwrap()
            .query_map(params![&partner_tag, old.version as i64], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(ledger, vec![2], "{ctx}: refused by the deleted cursor");
        assert_eq!(
            count(&d.db, "SELECT count(*) FROM tab_rows WHERE row_kind=3"),
            rows,
            "{ctx}"
        );
        assert!(
            server.rows[&partner_tag].deleted,
            "{ctx}: nothing republished"
        );
        assert!(identified(&d, &partner).is_some(), "{ctx}");
        server.rows.retain(|key, _| !key.ends_with("#stale"));
        replica::settle_all(
            &mut [&mut a, &mut b, &mut c, &mut d],
            &[&ka, &kb, &kc, &kd],
            &[3, 0, 1, 2],
            &mut server,
            &mut ops,
            limit,
        );
        let _ = (fa, fb, fc);
    }
}

/// The identification is one page-transaction step and idempotent. Every
/// write point of the identifying page aborts before COMMIT: the reopened D
/// still holds the tag-only record and nothing else changed. The completed
/// page identifies; after COMMIT a reopen and further pages leave the cursor
/// and ledger byte-identical; the four replicas then settle strictly.
#[test]
fn lj3_identification_is_idempotent_across_pages_and_failpoints() {
    let limit = 25;
    late_joiner!(
        limit,
        121,
        fa,
        fb,
        fc,
        fd,
        ca,
        cb,
        cc,
        cd,
        a,
        b,
        c,
        d,
        ka,
        kb,
        kc,
        kd,
        server,
        ops,
        partner,
        partner_tag,
        before,
        false
    );
    // C revives; D lands the survivor (its wait is form (b) only).
    replica::round(&mut c, &kc, &mut server, &mut ops, limit);
    replica::round(&mut a, &ka, &mut server, &mut ops, limit);
    replica::round(&mut b, &kb, &mut server, &mut ops, limit);
    replica::round(&mut d, &kd, &mut server, &mut ops, limit);
    assert!(replica::late_joiner_records(&d).contains_key(&partner_tag));
    assert!(identified(&d, &partner).is_none());
    drop((a, b, c, d));
    for k in 0..4 {
        let mut d = Store::open(&mut cd, &fd.path).unwrap();
        let held = pin_state(&fd);
        d.failure = Some(crate::data::tests::Failure::SyncPin(k));
        assert!(
            replica::first_pull(&mut d, &kd, &server, limit).is_err(),
            "failpoint {k}"
        );
        drop(d);
        assert_eq!(
            pin_state(&fd),
            held,
            "failpoint {k}: the page never committed"
        );
    }
    let mut d = Store::open(&mut cd, &fd.path).unwrap();
    replica::round(&mut d, &kd, &mut server, &mut ops, limit);
    assert!(identified(&d, &partner).is_some());
    assert!(!replica::late_joiner_records(&d).contains_key(&partner_tag));
    drop(d);
    let committed = pin_state(&fd);
    let mut d = Store::open(&mut cd, &fd.path).unwrap();
    replica::round(&mut d, &kd, &mut server, &mut ops, limit);
    replica::round(&mut d, &kd, &mut server, &mut ops, limit);
    drop(d);
    assert_eq!(pin_state(&fd), committed, "identification is idempotent");
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let mut c = Store::open(&mut cc, &fc.path).unwrap();
    let mut d = Store::open(&mut cd, &fd.path).unwrap();
    replica::settle_all(
        &mut [&mut a, &mut b, &mut c, &mut d],
        &[&ka, &kb, &kc, &kd],
        &[2, 0, 1, 3],
        &mut server,
        &mut ops,
        limit,
    );
    assert_eq!(replica::death_matched_waits(&d).len(), 1);
    let _ = before;
}

#[path = "data_sync_accept_rg37_tests.rs"]
mod rg37;
