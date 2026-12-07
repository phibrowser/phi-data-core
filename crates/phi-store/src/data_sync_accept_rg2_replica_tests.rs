//! M4 review fixes, G2 follower (2026-11-04): two-replica strict settles for a
//! split survivor whose partner's remote death is matched, converted by the
//! serialized Pin scope follower (review R-g2-1), and the unsplit revival
//! control. Both are ignored defect witnesses. Synthetic service and
//! temporary Stores only.
use super::*;
use crate::data::pin_scope::follower::{Dependency, Progress, Trigger};

fn tag(identity: &[u8]) -> String {
    phi_core::sync::prepared::EntityKey {
        kind: phi_core::projection::Kind::Pin,
        identity: identity.to_vec(),
    }
    .tag()
    .unwrap()
}
fn change_scope(store: &mut Store<'_, '_>, ops: &mut Operations) {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let out = command(
        store,
        ops,
        Command::ChangePinScope(pins::scope::ChangeScope {
            source: state.actual,
            target: pins::Scope::Profile,
            generation: state.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
        2_000_000,
    );
    assert!(matches!(out, Outcome::PinScopeRequested { .. }), "{out:?}");
}
/// The converted survivor: a single Profile row with no physical partner whose
/// retained projection seed stays awaiting (format byte 2). Returns its
/// published identity (the Profile-owned tuple), once a round has published it.
fn converted(store: &Store<'_, '_>) -> Option<Vec<u8>> {
    let (id, seed, partner): (String, Vec<u8>, Option<String>) = store
        .db
        .query_row(
            "SELECT local_id,pin_projection_seed,split_partner FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        seed[0], 2,
        "the converted survivor keeps its awaiting projection"
    );
    assert!(partner.is_none(), "no physical partner");
    store
        .db
        .query_row(
            "SELECT identity FROM entity_cursors WHERE kind=4 AND local_claim=?",
            [id],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
}
/// Every service Pin still names its split partner: no unlink is fabricated.
fn no_fabricated_unlink(server: &Service, partner: &str, ctx: &str) {
    let live = server.entities(commits::Kind::Pin);
    assert!(!live.is_empty(), "{ctx}");
    for e in live {
        let Some(EntityKind::PinTab(p)) = &e.kind else {
            panic!("{ctx}")
        };
        assert!(
            phi_core::pin_identity::local_lineages_equal(
                value(&p.split_partner_uuid).str(),
                partner
            ),
            "{ctx}: {p:?}"
        );
    }
}

/// Review R-g2-1: a claimed split pair on two replicas; a peer tombstones one
/// half, so each replica keeps the other half as a survivor whose partner's
/// death is matched (a stable state). The death lands before the Profile
/// choice, or is held by the pending choice and lands immediately before
/// Apply. The follower applies on its first Wake without any `PartnerInput`
/// wait or Cancel. The survivor converts as a single Pin that keeps its
/// native-parity awaiting projection: its Profile copy names the dead partner
/// lineage (no fabricated unlink), and the copy's published cursor waits for
/// that lineage. Both replicas reach the strict fixed point, also after
/// reopening, and `ExplicitRetry` then reports `Stable`.
///
/// Review R-g2-1b (P4 dead-partner equality, 2026-11-04): replica B, which
/// adopts the remote choice, holds A's published copy and P4-associates its
/// own converted awaiting copy with it, because the arrival's reference to the
/// dead lineage is equal state. The copy's wait is death-matched at lineage
/// level, so the strict settle lists no wait.
#[test]
fn rg2_two_replicas_convert_a_death_matched_split_survivor() {
    for during in [false, true] {
        let ctx = format!("death during the choice={during}");
        let fa = Fixture::new_replica("account", [141; 16]);
        let fb = Fixture::new_replica("account", [142; 16]);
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
        let ka = replica::initialize(&mut a, 181);
        let kb = replica::initialize(&mut b, 182);
        let mut server = Service::default();
        server.seed_profile(&a);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        let mut ops = Operations::default();
        let ids = create_pins(&mut a, &mut ops, "rg2", 1_000_020);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
        let survivor = identity_of(&a, 4, ids[0].as_str());
        let dead = identity_of(&a, 4, ids[1].as_str());
        let dead_lineage = phi_core::pin_identity::Key::decode(&dead)
            .unwrap()
            .lineage()
            .to_owned();
        if during {
            change_scope(&mut a, &mut ops);
        }
        server.tombstone(&tag(&dead));
        if during {
            drop(replica::pull(&mut a, &ka, &server, 25));
            let held: i64 =
                a.db.query_row(
                    "SELECT count(*) FROM unreadable_arrivals WHERE reason=5 AND disposition=3",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(held, 1, "{ctx}: the death is held by the pending choice");
        } else {
            // The stable scope lands the death; the matched wait needs no listing.
            replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
            for (st, who) in [(&a, "A"), (&b, "B")] {
                assert_eq!(
                    replica::death_matched_waits(st),
                    vec![survivor.clone()],
                    "{ctx} {who}"
                );
            }
            change_scope(&mut a, &mut ops);
        }
        let progress = a
            .follow_pin_scope_at(a.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        if let Progress::Waiting(w) = &progress {
            assert!(!w.dependencies.contains(&Dependency::PartnerInput), "{ctx}");
        }
        assert!(
            matches!(progress, Progress::Applied { .. }),
            "{ctx}: {progress:?}"
        );
        assert_eq!(converted(&a), None, "{ctx}: not yet published");
        // The copy publishes after the scope register is accepted.
        for _ in 0..8 {
            if converted(&a).is_some() {
                break;
            }
            replica::round(&mut a, &ka, &mut server, &mut ops, 25);
            replica::round(&mut b, &kb, &mut server, &mut ops, 25);
        }
        let copy = converted(&a).unwrap();
        replica::settle_expecting(
            &mut [&mut a, &mut b],
            &[&ka, &kb],
            &[0, 1],
            &mut server,
            &mut ops,
            25,
            &[],
        );
        let state = |st: &Store<'_, '_>| {
            let scope = st.inspect_pin_scope(st.token()).unwrap().unwrap();
            let claims: Vec<Vec<u8>> = st
                .db
                .prepare("SELECT identity FROM entity_cursors WHERE kind=4 AND local_claim IS NOT NULL ORDER BY identity")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            (
                scope.actual,
                scope.pending.is_none(),
                claims,
                replica::death_matched_waits(st),
            )
        };
        for (st, who) in [(&a, "A"), (&b, "B")] {
            assert_eq!(converted(st), Some(copy.clone()), "{ctx} {who}");
            let (actual, stable, claims, matched) = state(st);
            assert_eq!(actual, pins::Scope::Profile, "{ctx} {who}");
            assert!(stable, "{ctx} {who}");
            assert_eq!(claims, vec![survivor.clone(), copy.clone()], "{ctx} {who}");
            assert_eq!(matched, vec![survivor.clone(), copy.clone()], "{ctx} {who}");
        }
        no_fabricated_unlink(&server, &dead_lineage, &ctx);
        let before = (state(&a), state(&b));
        drop(a);
        drop(b);
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        for (st, who) in [(&mut a, "A"), (&mut b, "B")] {
            let p = st
                .follow_pin_scope_at(st.token(), 0, Trigger::ExplicitRetry, Some(date()))
                .unwrap();
            assert_eq!(p, Progress::Stable, "{ctx} {who}: after reopen");
        }
        replica::settle_expecting(
            &mut [&mut a, &mut b],
            &[&ka, &kb],
            &[0, 1],
            &mut server,
            &mut ops,
            25,
            &[],
        );
        assert_eq!(
            (state(&a), state(&b)),
            before,
            "{ctx}: stable across reopen"
        );
    }
}

/// The unsplit control (review R-g2-1c): replica A edits a synced Pin without
/// publishing, replica B deletes it, and A's edit survives the death with an
/// owed revival. A then changes App to Profile, with the death landing before
/// the choice (A publishes its revival first) or held by the pending choice.
/// Both orders reach the strict two-replica fixed point with one final state:
/// the App backup at the revival version with nothing owed, the Profile copy
/// published, and no held input.
///
/// E1 (2026-11-04): before the choice, A's own revival echo arrives after
/// Apply for a claim that is now an other-scope backup; as the exact echo of
/// the accepted association it is consumed. E2: during the choice, the
/// follower's pre-Apply death landing leaves the owed revival, so the
/// follower waits (`UnsentRequest`, then the request owner) while the
/// revival publishes in the still-actual scope, and applies after the ACK.
#[test]
fn rg2_unsplit_death_survivor_with_owed_revival_settles_across_a_conversion() {
    let mut finals = Vec::new();
    for during in [false, true] {
        let ctx = format!("death during the choice={during}");
        let fa = Fixture::new_replica("account", [143; 16]);
        let fb = Fixture::new_replica("account", [144; 16]);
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
        let ka = replica::initialize(&mut a, 191);
        let kb = replica::initialize(&mut b, 192);
        let mut server = Service::default();
        server.seed_profile(&a);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        let mut ops = Operations::default();
        let Outcome::Created { ids, .. } = command(
            &mut a,
            &mut ops,
            Command::CreatePins(pins::Create {
                owner: pins::Owner::App,
                scope_generation: gen0(),
                entries: vec![pins::NewPin {
                    panes: Vec::new(),
                    title: "revived".into(),
                    url: UrlInput::Serialized("https://revived.test/".into()),
                    partner: None,
                    layout: None,
                }],
                index: Some(0),
            }),
            1_000_020,
        ) else {
            panic!("pin create")
        };
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
        let pin = identity_of(&a, 4, ids[0].as_str());
        edit_pin(
            &mut a,
            &mut ops,
            ids[0].as_str(),
            "edited before delete",
            2_000_050,
        );
        if during {
            change_scope(&mut a, &mut ops);
        }
        let b0 = claim(&b, 4, &pin);
        let out = command(
            &mut b,
            &mut ops,
            Command::DeletePin(pins::Delete {
                only_this_pane: false,
                id: LocalTabId::new(b0).unwrap(),
                owner: pins::Owner::App,
                scope_generation: gen0(),
            }),
            3_000_100,
        );
        assert!(matches!(out, Outcome::Changed(_)), "{ctx}");
        replica::round(&mut b, &kb, &mut server, &mut ops, 25);
        if during {
            drop(replica::pull(&mut a, &ka, &server, 25));
        } else {
            replica::round(&mut a, &ka, &mut server, &mut ops, 25);
            change_scope(&mut a, &mut ops);
        }
        let mut progress = a
            .follow_pin_scope_at(a.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        if during {
            // E2: the revival publishes before Apply, in the App scope.
            let Progress::Waiting(w) = &progress else {
                panic!("{ctx}: {progress:?}")
            };
            assert_eq!(w.dependencies, vec![Dependency::UnsentRequest], "{ctx}");
            let owed = |st: &Store<'_, '_>| -> bool {
                st.db
                    .query_row(
                        "SELECT pending_outbound IS NOT NULL FROM entity_cursors WHERE kind=4 AND identity=?",
                        [&pin],
                        |r| r.get(0),
                    )
                    .unwrap()
            };
            assert!(owed(&a), "{ctx}: the revival is owed before Apply");
            for _ in 0..8 {
                replica::round(&mut a, &ka, &mut server, &mut ops, 25);
                // Each round changes the revision, so Wake re-attempts.
                progress = a
                    .follow_pin_scope_at(a.token(), 0, Trigger::Wake, Some(date()))
                    .unwrap();
                if matches!(progress, Progress::Applied { .. }) {
                    break;
                }
            }
            assert!(!owed(&a), "{ctx}: the revival published before Apply");
        }
        assert!(
            matches!(progress, Progress::Applied { .. }),
            "{ctx}: {progress:?}"
        );
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
        // One final state in both orders: the App backup at the revival
        // version with nothing owed and no held input.
        let backup: (Option<i64>, bool, bool) = a
            .db
            .query_row(
                "SELECT server_version,server_payload IS NOT NULL,pending_outbound IS NULL FROM entity_cursors WHERE kind=4 AND identity=?",
                [&pin],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert!(backup.1 && backup.2, "{ctx}: {backup:?}");
        // E1: A's own revival echo at the accepted version was consumed
        // (disposition 10), not left held, although the claim is now the
        // App backup of another scope.
        let echo: Vec<i64> = a
            .db
            .prepare("SELECT disposition FROM unreadable_arrivals WHERE tag_hash=? AND reason=3 AND server_version=?")
            .unwrap()
            .query_map(params![tag(&pin), backup.0], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(echo, vec![10], "{ctx}: the exact echo is consumed");
        finals.push((backup.0, replica::projection(&a)));
    }
    assert_eq!(finals[0], finals[1], "both death orders end in one state");
}

#[path = "data_sync_accept_rg28_tests.rs"]
mod rg28;

#[path = "data_sync_wide_replica_tests.rs"]
mod wide_replica;
