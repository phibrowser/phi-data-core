//! Three-replica witness for Pin input held during a pending scope choice
//! (owner decision 2026-10-30): replica A starts a scope change, replica B has
//! not seen the choice yet and edits/deletes already-synced Pins, A applies and
//! all replicas settle.
use super::replica_harness::{self as replica, Operations, Service};
use super::*;
use crate::data::pin_scope::follower::{Progress, Trigger};
use phi_core::{
    bookmarks::creation::UrlInput,
    pins,
    wire::{EntityKind, Scalar, commits, value},
};

fn command(
    store: &mut Store<'_, '_>,
    ops: &mut Operations,
    command: Command,
    wall: i64,
) -> Outcome {
    let request = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command,
    };
    store
        .execute_at(
            store.token(),
            &request,
            LocalTimestamp::from_unix_milliseconds(wall),
        )
        .unwrap()
}
fn gen0() -> phi_core::ids::Generation {
    phi_core::ids::Generation::new(0).unwrap()
}
fn claim(store: &Store<'_, '_>, identity: &[u8]) -> Option<String> {
    store
        .db
        .query_row(
            "SELECT local_claim FROM entity_cursors WHERE kind=4 AND identity=?",
            [identity],
            |r| r.get(0),
        )
        .unwrap()
}
fn identity(store: &Store<'_, '_>, local: &str) -> Vec<u8> {
    store
        .db
        .query_row(
            "SELECT identity FROM entity_cursors WHERE kind=4 AND local_claim=?",
            [local],
            |r| r.get(0),
        )
        .unwrap()
}
fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}
fn titles(store: &Store<'_, '_>) -> Vec<String> {
    let mut q = store
        .db
        .prepare("SELECT title FROM tab_rows WHERE row_kind=3 ORDER BY title")
        .unwrap();
    q.query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
/// The shared `replica::round` at page size 25: a publication blocked on a
/// scope dependency (pending choice or unaccepted scope register) ends the
/// round; the follower and later rounds release it.
fn round(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
) -> usize {
    replica::round(store, private, server, ops, 25)
}
/// The shared strict settle (G3-F2): rounds for every replica, each follower
/// applying an adopted choice, then strict quiescence and equality.
fn settle(
    stores: &mut [&mut Store<'_, '_>; 3],
    keys: &[&DevicePrivateKey; 3],
    server: &mut Service,
    ops: &mut Operations,
) {
    let [a, b, c] = stores;
    replica::settle_all(
        &mut [&mut **a, &mut **b, &mut **c],
        keys,
        &[0, 1, 2],
        server,
        ops,
        25,
    );
}

#[test]
fn three_replicas_land_a_peer_edit_held_during_a_pending_scope_choice() {
    for delete in [false, true] {
        let fs: Vec<_> = (0..3)
            .map(|i| Fixture::new_replica("account", [201 + i; 16]))
            .collect();
        for f in &fs {
            let db = f.connection();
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
        let mut la = locking::AccountLock::acquire(&fs[0].dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fs[1].dir).unwrap();
        let mut lc = locking::AccountLock::acquire(&fs[2].dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fs[0].identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fs[1].identity).unwrap();
        let mut cc = ControlStore::open(&mut lc, &fs[2].identity).unwrap();
        let mut a = Store::open(&mut ca, &fs[0].path).unwrap();
        let mut b = Store::open(&mut cb, &fs[1].path).unwrap();
        let mut c = Store::open(&mut cc, &fs[2].path).unwrap();
        let ka = replica::initialize(&mut a, 211);
        let kb = replica::initialize(&mut b, 212);
        let kc = replica::initialize(&mut c, 213);
        let keys = [&ka, &kb, &kc];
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
                entries: (0..2)
                    .map(|n| pins::NewPin {
                        panes: Vec::new(),
                        title: format!("held pin {n}"),
                        url: UrlInput::Serialized(format!("https://held.test/{n}")),
                        partner: None,
                        layout: None,
                    })
                    .collect(),
                index: Some(0),
            }),
            1_000_020,
        ) else {
            panic!("pin create")
        };
        {
            let mut s = [&mut a, &mut b, &mut c];
            settle(&mut s, &keys, &mut server, &mut ops);
        }
        let edited = identity(&a, ids[0].as_str());
        let deleted = identity(&a, ids[1].as_str());
        // A starts the choice; nobody has received it yet.
        let state = a.inspect_pin_scope(a.token()).unwrap().unwrap();
        let transition = ops.next();
        let requested = a
            .execute_at(
                a.token(),
                &Request {
                    store: a.token.store,
                    operation: transition,
                    expected_revision: None,
                    command: Command::ChangePinScope(pins::scope::ChangeScope {
                        source: state.actual,
                        target: pins::Scope::Profile,
                        generation: state.generation,
                        preferred_profile: None,
                        preferred_space: None,
                    }),
                },
                LocalTimestamp::from_unix_milliseconds(2_000_000),
            )
            .unwrap();
        let Outcome::PinScopeRequested { revision, .. } = requested else {
            panic!("{requested:?}")
        };
        // B edits one synced Pin and (optionally) deletes the other, then
        // publishes before it has seen A's choice.
        let be = claim(&b, &edited).unwrap();
        assert!(matches!(
            command(
                &mut b,
                &mut ops,
                Command::EditPin(pins::Edit {
                    id: LocalTabId::new(be).unwrap(),
                    owner: pins::Owner::App,
                    scope_generation: gen0(),
                    title: Some("edited by B".into()),
                    url: None,
                }),
                2_000_100,
            ),
            Outcome::Changed(_)
        ));
        if delete {
            let bd = claim(&b, &deleted).unwrap();
            assert!(matches!(
                command(
                    &mut b,
                    &mut ops,
                    Command::DeletePin(pins::Delete {
                        only_this_pane: false,
                        id: LocalTabId::new(bd).unwrap(),
                        owner: pins::Owner::App,
                        scope_generation: gen0(),
                    }),
                    2_000_101,
                ),
                Outcome::Changed(_)
            ));
        }
        round(&mut b, &kb, &mut server, &mut ops);
        // A pulls B's input while its choice is pending: held raw.
        let h = replica::pull(&mut a, &ka, &server, 25);
        drop(h);
        assert!(
            count(
                &a.db,
                "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0"
            ) > 0
        );
        // A's follower applies its own choice: a held death of a claimed
        // source lands first, then the conversion consumes the held edit.
        let _ = (transition, revision);
        let progress = a
            .follow_pin_scope_at(a.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
        {
            let mut s = [&mut a, &mut b, &mut c];
            settle(&mut s, &keys, &mut server, &mut ops);
        }
        // Every replica reaches the new scope with B's edit on both the App
        // source backup and its Profile copy; an untouched Pin converts too.
        // The deleted Pin is absent everywhere.
        let mut expected = vec!["edited by B".to_string(), "edited by B".to_string()];
        if !delete {
            expected.extend(["held pin 1".to_string(), "held pin 1".to_string()]);
        }
        let held = "SELECT count(*) FROM unreadable_arrivals WHERE disposition IN(0,8)";
        for (store, who) in [(&a, "A"), (&b, "B"), (&c, "C")] {
            let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
            assert_eq!(state.actual, pins::Scope::Profile, "{who} delete={delete}");
            assert!(state.pending.is_none(), "{who}");
            assert_eq!(titles(store), expected, "{who}");
        }
        assert_eq!(count(&a.db, held), 0, "A: unresolved arrivals");
        // Ordinal-zero fan-in (G1-F2): B and C each convert their own copies
        // when they apply the remote choice, then associate the Profile-owned
        // identities that A publishes instead of holding them raw. Every
        // replica ends with the same claimed identities and nothing held.
        let identities = |store: &Store<'_, '_>| -> Vec<Vec<u8>> {
            let mut q = store
                .db
                .prepare("SELECT identity FROM entity_cursors WHERE kind=4 AND local_claim IS NOT NULL ORDER BY identity")
                .unwrap();
            q.query_map([], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        for (store, who) in [(&b, "B"), (&c, "C")] {
            assert_eq!(count(&store.db, held), 0, "{who}: unresolved arrivals");
            assert_eq!(identities(store), identities(&a), "{who}");
        }
        if delete {
            for (store, who) in [(&a, "A"), (&b, "B"), (&c, "C")] {
                assert!(claim(store, &deleted).is_none(), "{who}");
            }
        }
        // The edit reached the service for the edited Pin.
        assert!(server.entities(commits::Kind::Pin).iter().any(|e| {
            matches!(&e.kind, Some(EntityKind::PinTab(p)) if value(&p.title).str() == "edited by B")
        }));
    }
}
