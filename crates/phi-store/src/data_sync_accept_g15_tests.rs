//! M4 acceptance G1.3: three-device ordinal-zero fan-in through the synthetic
//! service, with one device offline until the other two converge. Follows the
//! G1-F2 owner policy (2026-10-30): the same Pins converted to the same new
//! scope associate automatically, without a repair case or prompt.
use super::replica_harness::{self as replica, Operations, Service};
use super::*;
use crate::data::pin_scope::follower::{Progress, Trigger};
use phi_core::{
    pins::{
        self, Scope,
        scope::{ApplyScope, ChangeScope},
    },
    wire::{EntityKind, PhiEntity, PinOwner},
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
fn profile_rows(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1 AND pin_dormant=0",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
fn replica_fixture(uuid: u8) -> Fixture {
    let f = Fixture::new_replica("account", [uuid; 16]);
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
    drop(db);
    f
}
/// ChangePinScope to Profile and ApplyPinScope on one device.
fn convert_to_profile(store: &mut Store<'_, '_>, ops: &mut Operations) {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let choice = Request {
        store: store.token.store,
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
    let requested = store.execute_at(store.token(), &choice, date()).unwrap();
    assert!(matches!(requested, Outcome::PinScopeRequested { .. }));
    let apply = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command: Command::ApplyPinScope(ApplyScope {
            transition: choice.operation,
            desired_revision: requested.revision(),
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::Changed(_)
    ));
}

/// Three replicas share two App Pins. C goes offline; A converts to Profile
/// and publishes; B follows and A and B converge strictly. C then rejoins,
/// either following the remote decision or having converted the same Pins
/// itself while offline. Every replica ends with exactly one live Profile
/// identity per Pin (the creation lineage), no repair record, equal claims and
/// the strict three-replica fixed point.
#[test]
fn accept_g1_three_devices_converting_the_same_pins_fan_in_without_repair() {
    for c_converts_offline in [false, true] {
        let ctx = format!("c_converts_offline={c_converts_offline}");
        let (fa, fb, fc) = (
            replica_fixture(97),
            replica_fixture(98),
            replica_fixture(99),
        );
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut lc = locking::AccountLock::acquire(&fc.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut cc = ControlStore::open(&mut lc, &fc.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let mut c = Store::open(&mut cc, &fc.path).unwrap();
        let ka = replica::initialize(&mut a, 151);
        let kb = replica::initialize(&mut b, 152);
        let kc = replica::initialize(&mut c, 153);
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
                        title: format!("fan-in pin {n}"),
                        url: phi_core::bookmarks::creation::UrlInput::Serialized(format!(
                            "https://three.test/{n}"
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
        replica::settle_all(
            &mut [&mut a, &mut b, &mut c],
            &[&ka, &kb, &kc],
            &[0, 1, 2],
            &mut server,
            &mut ops,
            25,
        );
        let app = live(&a);
        assert_eq!(app.len(), 2);
        assert_eq!(app, live(&b));
        assert_eq!(app, live(&c));
        // C is offline from here on.
        if c_converts_offline {
            convert_to_profile(&mut c, &mut ops);
        }
        convert_to_profile(&mut a, &mut ops);
        for _ in 0..3 {
            replica::round(&mut a, &ka, &mut server, &mut ops, 25);
        }
        drop(replica::pull(&mut b, &kb, &server, 25));
        assert!(
            b.inspect_pin_scope(b.token())
                .unwrap()
                .unwrap()
                .pending
                .is_some(),
            "{ctx}: B sees the pending scope"
        );
        let progress = b
            .follow_pin_scope_at(b.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        assert!(
            matches!(progress, Progress::Applied { .. }),
            "{ctx}: {progress:?}"
        );
        assert_eq!(
            scope_formats(&b),
            vec![20],
            "{ctx}: named ordinal-zero match"
        );
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
        assert_eq!(live(&a), live(&b), "{ctx}");
        for store in [&a, &b] {
            assert_eq!(repairs(store), (0, 0), "{ctx}");
            assert_eq!(profile_rows(store), 2, "{ctx}");
        }
        let converged = live(&a);
        // C rejoins.
        if !c_converts_offline {
            drop(replica::pull(&mut c, &kc, &server, 25));
            assert!(
                c.inspect_pin_scope(c.token())
                    .unwrap()
                    .unwrap()
                    .pending
                    .is_some(),
                "{ctx}: C sees the pending scope"
            );
            let progress = c
                .follow_pin_scope_at(c.token(), 0, Trigger::Wake, Some(date()))
                .unwrap();
            assert!(
                matches!(progress, Progress::Applied { .. }),
                "{ctx}: {progress:?}"
            );
            assert_eq!(
                scope_formats(&c),
                vec![20],
                "{ctx}: named ordinal-zero match"
            );
        }
        replica::settle_all(
            &mut [&mut a, &mut b, &mut c],
            &[&ka, &kb, &kc],
            &[2, 0, 1],
            &mut server,
            &mut ops,
            25,
        );
        for store in [&a, &b, &c] {
            assert_eq!(repairs(store), (0, 0), "{ctx}");
            assert_eq!(profile_rows(store), 2, "{ctx}: no duplicate Profile Pins");
        }
        let actual = live(&a);
        assert_eq!(actual, live(&b), "{ctx}");
        assert_eq!(actual, live(&c), "{ctx}");
        let profile: Vec<_> = actual
            .iter()
            .map(|(_, raw)| decoded(raw))
            .filter(|pin| matches!(pin.owner, PinOwner::Profile(_)))
            .collect();
        assert_eq!(profile.len(), 2, "{ctx}: one live Profile identity per Pin");
        assert_eq!(
            profile
                .iter()
                .map(|p| p.pin_uuid.clone())
                .collect::<std::collections::BTreeSet<_>>(),
            app.iter().map(|(_, raw)| decoded(raw).pin_uuid).collect(),
            "{ctx}: creation lineages kept"
        );
        if !c_converts_offline {
            assert_eq!(actual, converged, "{ctx}: C's rejoin changes nothing");
        }
        drop((a, b, c));
        let a = Store::open(&mut ca, &fa.path).unwrap();
        let b = Store::open(&mut cb, &fb.path).unwrap();
        let c = Store::open(&mut cc, &fc.path).unwrap();
        assert_eq!(live(&a), actual);
        assert_eq!(live(&b), actual);
        assert_eq!(live(&c), actual);
    }
}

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
fn app_rows(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0 AND pin_dormant=0",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
const ORDINARY: &str = "Ordinary";
const ORDINARY_UUID: &str = "ordinary";
/// A second mapped Profile at rest, as in the M4 replica suite.
fn seed_ordinary(store: &mut Store<'_, '_>) {
    store
        .commit_lifecycle(|db| {
            let rev = header(db)?.0 + 1;
            db.execute("INSERT INTO profiles(local_id,guid,display_name,availability,revision,scope) VALUES(?1,'ordinary-guid','Work',0,?2,0)", rusqlite::params![ORDINARY, rev])?;
            db.execute(
                "INSERT INTO profile_mappings VALUES(?1,CAST(?2 AS BLOB),?3,0)",
                rusqlite::params![ORDINARY, ORDINARY_UUID, rev],
            )?;
            Ok(())
        })
        .unwrap();
}
fn convert_to_app(store: &mut Store<'_, '_>, ops: &mut Operations) {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let choice = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command: Command::ChangePinScope(ChangeScope {
            source: state.actual,
            target: Scope::App,
            generation: state.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    };
    let requested = store.execute_at(store.token(), &choice, date()).unwrap();
    assert!(matches!(requested, Outcome::PinScopeRequested { .. }));
    let apply = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command: Command::ApplyPinScope(ApplyScope {
            transition: choice.operation,
            desired_revision: requested.revision(),
        }),
    };
    let applied = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(applied, Outcome::Changed(_)), "{applied:?}");
}

/// M4 acceptance G1.13 for positive ordinals. Two replicas share one Pin
/// lineage under two mapped Profiles (published by A, received by B), with
/// different titles, so Profile -> App conversion allocates ordinal zero and
/// the derived ordinal-one identity on each device. Both devices convert the
/// same Pins to App, in both device orders and concurrently (they meet only at
/// the page owner and commit path). Neither creates a repair record; every
/// replica ends with the same two live App identities and the strict
/// two-replica fixed point.
#[test]
fn accept_g1_positive_ordinal_conversion_converges_in_both_device_orders() {
    for first_is_a in [true, false] {
        positive_ordinal_conversion(first_is_a, false);
    }
}

/// [`accept_g1_positive_ordinal_conversion_converges_in_both_device_orders`]
/// when both devices convert before either receives the other's converted
/// Pins. The second device converts without input (kind-31 v22 around its
/// bindings body). Since the replica-independent ordinal order (2026-11-03)
/// both devices assign the same ordinals and content, so the first device's
/// two App Pins arrive at the second device's own identities with equal
/// signatures. D3 (kind-32 v3, 2026-11-03): the stable-scope page owner admits
/// the ordinal-zero arrival by rule (b) (the base has two candidates on the
/// page, the ordinal-zero row and the ordinal-one continuation; equal final
/// signature; disclosed lineage) and records it in kind-32 v3 (format 3); the
/// ordinal-one arrival matches by the unchanged v1 continuation rule (format
/// 1). Both replicas reach the strict fixed point. Owner policy G1-F2
/// (2026-10-30) requires the automatic association.
#[test]
fn accept_g1_concurrent_positive_ordinal_conversions_converge() {
    for first_is_a in [true, false] {
        positive_ordinal_conversion(first_is_a, true);
    }
}

fn positive_ordinal_conversion(first_is_a: bool, concurrent: bool) {
    {
        let ctx = format!("first_is_a={first_is_a} concurrent={concurrent}");
        let fa = Fixture::new_replica("account", [101; 16]);
        let fb = Fixture::new_replica("account", [102; 16]);
        for f in [&fa, &fb] {
            let db = f.connection();
            db.execute_batch(
                "DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'",
            )
            .unwrap();
            fixture_pin_scope(&db, 1).unwrap();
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
        let ka = replica::initialize(&mut a, 161);
        let kb = replica::initialize(&mut b, 162);
        for store in [&mut a, &mut b] {
            seed_ordinary(store);
        }
        let mut server = Service::default();
        server.seed_profile(&a);
        server.seed(
            phi_core::wire::commits::Kind::Profile,
            &metadata_tests::profile(ORDINARY_UUID, "Work", 100),
        );
        let mut ops = Operations::default();
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
        let mut created = Vec::new();
        for (profile, title) in [("Default", "variant one"), (ORDINARY, "variant two")] {
            let Outcome::Created { ids, .. } = command(
                &mut a,
                &mut ops,
                Command::CreatePins(pins::Create {
                    owner: pins::Owner::Profile(LocalProfileId::new(profile.into()).unwrap()),
                    scope_generation: phi_core::ids::Generation::new(0).unwrap(),
                    entries: vec![pins::NewPin {
                        panes: Vec::new(),
                        title: title.into(),
                        url: phi_core::bookmarks::creation::UrlInput::Serialized(
                            "https://positive.test/".into(),
                        ),
                        partner: None,
                        layout: None,
                    }],
                    index: Some(0),
                }),
            ) else {
                panic!("{ctx}")
            };
            created.push(ids[0].clone());
        }
        // One lineage under both Profiles, before the first publication.
        a.commit_lifecycle(|db| {
            db.execute(
                "UPDATE tab_rows SET pin_lineage=(SELECT pin_lineage FROM tab_rows WHERE local_id=?1) WHERE local_id=?2",
                params![created[0].as_str(), created[1].as_str()],
            )?;
            Ok(())
        })
        .unwrap();
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
        let profile = live(&a);
        assert_eq!(profile.len(), 2, "{ctx}");
        assert_eq!(profile, live(&b), "{ctx}");
        let lineages: std::collections::BTreeSet<_> = profile
            .iter()
            .map(|(_, raw)| decoded(raw).pin_uuid)
            .collect();
        assert_eq!(lineages.len(), 1, "{ctx}: one lineage, two owners");
        let base = lineages.into_iter().next().unwrap();
        let derived = phi_core::pin_identity::derived_lineage(
            &phi_core::pin_identity::local_lineage_key(&base),
            1,
        );
        let (first, kf, second, ks) = if first_is_a {
            (&mut a, &ka, &mut b, &kb)
        } else {
            (&mut b, &kb, &mut a, &ka)
        };
        let pins_on_server = |server: &Service| {
            server
                .rows
                .values()
                .filter(|r| r.kind == phi_core::wire::commits::Kind::Pin)
                .count()
        };
        convert_to_app(first, &mut ops);
        if concurrent {
            // Only the scope register crosses; the converted Pins wait for its ACK.
            replica::round(first, kf, &mut server, &mut ops, 25);
            assert_eq!(pins_on_server(&server), 2, "{ctx}: no converted Pin yet");
        } else {
            for _ in 0..3 {
                replica::round(first, kf, &mut server, &mut ops, 25);
            }
            assert_eq!(pins_on_server(&server), 4, "{ctx}: both App Pins published");
        }
        drop(replica::pull(second, ks, &server, 25));
        assert!(
            second
                .inspect_pin_scope(second.token())
                .unwrap()
                .unwrap()
                .pending
                .is_some(),
            "{ctx}: the second device sees the pending scope"
        );
        let progress = second
            .follow_pin_scope_at(second.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        assert!(
            matches!(progress, Progress::Applied { .. }),
            "{ctx}: {progress:?}"
        );
        let formats = scope_formats(second);
        eprintln!("G1.13 {ctx}: second kind-31 formats {formats:?}");
        if !concurrent {
            assert_eq!(formats, vec![21], "{ctx}: named positive-ordinal match");
        }
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
        for store in [&a, &b] {
            assert_eq!(repairs(store), (0, 0), "{ctx}");
            assert_eq!(app_rows(store), 2, "{ctx}: no duplicate App Pins");
        }
        let matches = [page_matches(&a), page_matches(&b)].concat();
        eprintln!("G1.13 {ctx}: kind-32 formats {matches:?}");
        if concurrent {
            // The device that first pulls the other's App Pins (the settle
            // order decides which) meets them at its page owner: ordinal one
            // by v1 (format 1), ordinal zero by rule (b) in v3 (format 3).
            // The other device then receives only ordinary updates to its
            // established identities.
            let mut formats = [page_matches(&a), page_matches(&b)];
            for f in &mut formats {
                f.sort();
            }
            assert!(
                formats == [vec![], vec![1, 3]] || formats == [vec![1, 3], vec![]],
                "{ctx}: {formats:?}"
            );
        } else {
            assert!(matches.is_empty(), "{ctx}: {matches:?}");
        }
        let actual = live(&a);
        assert_eq!(actual, live(&b), "{ctx}");
        let app: std::collections::BTreeSet<_> = actual
            .iter()
            .map(|(_, raw)| decoded(raw))
            .filter(|pin| matches!(pin.owner, PinOwner::App))
            .map(|pin| pin.pin_uuid)
            .collect();
        assert_eq!(
            app,
            std::collections::BTreeSet::from([base.clone(), derived.as_str().to_owned()]),
            "{ctx}: ordinal zero and the derived ordinal-one identity"
        );
        drop((a, b));
        let a = Store::open(&mut ca, &fa.path).unwrap();
        let b = Store::open(&mut cb, &fb.path).unwrap();
        assert_eq!(live(&a), actual, "{ctx}");
        assert_eq!(live(&b), actual, "{ctx}");
    }
}
