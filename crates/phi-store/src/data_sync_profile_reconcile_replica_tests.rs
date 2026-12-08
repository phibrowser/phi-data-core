//! Witnesses of open point 21 (owner decision of 2026-11-19) at a round's
//! admission, on two enrolled replicas of one account: a store follows the
//! native Profiles of its device, and a Profile that is absent on one device
//! publishes nothing (no tombstone, no change). The Store part of the
//! reconciliation is witnessed in `data_profile_reconcile_tests.rs`.
use super::replica_harness::{self as replica, Operations, Service};
use super::*;
use crate::data::profile_reconcile::{Hold, Reconciliation};
use phi_core::commands::CreateSpace;

const ORDINARY: &str = "Ordinary";
const ORDINARY_UUID: &str = "ordinary";

#[path = "data_sync_profile_absent_replica_tests.rs"]
mod absent;
#[path = "data_sync_device_only_replica_tests.rs"]
mod device_only;
#[path = "data_sync_pin_icon_replica_tests.rs"]
mod pin_icon;
#[path = "data_sync_pin_widening_replica_tests.rs"]
mod pin_widening;
#[path = "data_sync_wide_split_wire_replica_tests.rs"]
mod wide_split_wire;

fn replica_fixture(uuid: u8, pin_scope: i64) -> Fixture {
    let f = Fixture::new_replica("account", [uuid; 16]);
    let db = f.connection();
    db.execute_batch(
        "DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'",
    )
    .unwrap();
    fixture_pin_scope(&db, pin_scope).unwrap();
    db.execute(
        "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
        [],
    )
    .unwrap();
    drop(db);
    f
}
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
fn listed(rows: &[(&str, &str)]) -> Vec<NativeProfile> {
    rows.iter()
        .map(|(id, name)| NativeProfile {
            id: LocalProfileId::new((*id).into()).unwrap(),
            name: (*name).into(),
            device_only: false,
        })
        .collect()
}
fn availability(store: &Store<'_, '_>, id: &str) -> Option<i64> {
    store
        .db
        .query_row(
            "SELECT availability FROM profiles WHERE local_id=?",
            [id],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
}
/// A round whose native inventory is `rows`, up to the admission's answer.
fn admit(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    rows: &[(&str, &str)],
) -> Result<sync::Handle, Error> {
    let proof = fresh(store, private);
    let now = store.sync_session.observed_time();
    store
        .request_sync(store.token(), now, phi_core::sync::schedule::Demand::User)
        .unwrap();
    let inventory = store
        .begin_sync_round(store.token(), current_domain(store), &proof, private, now)
        .unwrap();
    let handle = inventory.handle().clone();
    store
        .finish_sync_inventory(inventory, InventoryResult::Observed(listed(rows)))
        .map(|()| handle)
}
/// Pull and publish within an admitted round until the replica has nothing
/// more to send.
fn pull_and_publish(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
) {
    use crate::data::sync::publish::{self, Preparation};
    replica::pull_remaining(store, h, private, server, 25);
    for _ in 0..128 {
        let attempt = match store
            .prepare_sync_next(store.token(), h, ops.next(), private)
            .unwrap()
        {
            Preparation::Ready(p) => store.issue_sync_commit(store.token(), p, private).unwrap(),
            Preparation::Blocked(publish::Block::MetadataPending) => continue,
            Preparation::Blocked(publish::Block::Dependency | publish::Block::PinScope)
            | Preparation::NoChange => return,
            other => panic!("unexpected preparation: {other:?}"),
        };
        let body = server.commit(attempt.device_id(), attempt.body());
        match replica::accept(store, attempt, &body) {
            publish::Progress::Accepted => {}
            publish::Progress::PullRequired => {
                replica::pull_remaining(store, h, private, server, 25)
            }
            other => panic!("unexpected commit result: {other:?}"),
        }
    }
    panic!("publication did not drain")
}
/// The service's rows, comparable: tag, kind, version, deletion, content.
fn served(server: &Service) -> Vec<(String, String, u64, bool, Vec<u8>)> {
    server
        .rows
        .values()
        .map(|r| {
            (
                r.tag.clone(),
                format!("{:?}", r.kind),
                r.version,
                r.deleted,
                r.specifics.clone(),
            )
        })
        .collect()
}
/// What a replica holds of the Ordinary Profile: its row (without its
/// revision and availability), mapping, Spaces and their tab rows.
fn ordinary_rows(store: &Store<'_, '_>) -> Vec<Vec<rusqlite::types::Value>> {
    let mut out = Vec::new();
    for sql in [
        "SELECT local_id,guid,display_name FROM profiles WHERE local_id=?1",
        "SELECT * FROM profile_mappings WHERE local_id=?1",
        "SELECT * FROM spaces WHERE profile_id=?1 ORDER BY local_id",
        "SELECT * FROM tab_rows WHERE profile_id=?1 ORDER BY local_id",
        "SELECT * FROM bookmark_roots WHERE profile_id=?1 ORDER BY 1,2,3",
    ] {
        let mut q = store.db.prepare(sql).unwrap();
        let n = q.column_count();
        out.extend(
            q.query_map([ORDINARY], |r| {
                (0..n)
                    .map(|i| r.get::<_, rusqlite::types::Value>(i))
                    .collect::<Result<Vec<_>, _>>()
            })
            .unwrap()
            .map(Result::unwrap),
        );
    }
    out
}
fn pending_deaths(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM entity_cursors WHERE pending_tombstone<>0 OR pending_delete<>0",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

/// Two enrolled replicas of one account at rest, sharing a second mapped
/// Profile (`Ordinary`) that owns a Space; `f` gets A, its key, B, its key,
/// the service and the operation counter.
fn with_pair(
    f: impl FnOnce(
        &mut Store<'_, '_>,
        &DevicePrivateKey,
        &mut Store<'_, '_>,
        &DevicePrivateKey,
        &mut Service,
        &mut Operations,
    ),
) {
    with_pair_in(0, f)
}
/// [`with_pair`] with both replicas at the Pin scope `pin_scope` (0 App,
/// 1 Profile, 2 Space).
fn with_pair_in(
    pin_scope: i64,
    f: impl FnOnce(
        &mut Store<'_, '_>,
        &DevicePrivateKey,
        &mut Store<'_, '_>,
        &DevicePrivateKey,
        &mut Service,
        &mut Operations,
    ),
) {
    let fa = replica_fixture(111, pin_scope);
    let fb = replica_fixture(112, pin_scope);
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let ka = replica::initialize(&mut a, 171);
    let kb = replica::initialize(&mut b, 172);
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
    let outcome = a
        .execute_at(
            a.token(),
            &Request {
                store: a.token.store,
                operation: ops.next(),
                expected_revision: None,
                command: Command::CreateSpace(CreateSpace {
                    profile: LocalProfileId::new(ORDINARY.into()).unwrap(),
                    name: "Ordinary Space".into(),
                    color_hex: "#123456".into(),
                    icon_name: "phi:work".into(),
                    root_title: "Bookmarks".into(),
                    after: None,
                }),
            },
            date(),
        )
        .unwrap();
    assert!(
        matches!(outcome, Outcome::SpaceCreated { .. }),
        "{outcome:?}"
    );
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    let space_on_b =
        b.db.query_row(
            "SELECT count(*) FROM spaces WHERE profile_id=? AND name='Ordinary Space'",
            [ORDINARY],
            |r| r.get::<_, i64>(0),
        )
        .unwrap();
    assert_eq!(space_on_b, 1, "B has the Ordinary Space");
    f(&mut a, &ka, &mut b, &kb, &mut server, &mut ops)
}
/// The first round of a changed native list: while the round holds the
/// Profile set, a reconciliation from outside the round is held; the
/// admission then reconciles at its boundary and pauses once.
fn first_admission(store: &mut Store<'_, '_>, private: &DevicePrivateKey, rows: &[(&str, &str)]) {
    let proof = fresh(store, private);
    let now = store.sync_session.observed_time();
    store
        .request_sync(store.token(), now, phi_core::sync::schedule::Demand::User)
        .unwrap();
    let inventory = store
        .begin_sync_round(store.token(), current_domain(store), &proof, private, now)
        .unwrap();
    let before = header(&store.db).unwrap();
    assert_eq!(
        store
            .reconcile_native_profiles(store.token(), &listed(rows))
            .unwrap(),
        Reconciliation::Held(Hold::Sync)
    );
    assert_eq!(header(&store.db).unwrap(), before);
    // Old rule (M4): MappingPaused, and nothing written.
    assert_eq!(
        store.finish_sync_inventory(inventory, InventoryResult::Observed(listed(rows))),
        Err(Error::SyncGate(round::Gate::MappingPaused))
    );
    assert_eq!(
        header(&store.db).unwrap().0,
        before.0 + 1,
        "one reconciliation"
    );
}

/// On replica A the mapped `Ordinary` Profile is missing from the native
/// list: the round's admission marks it absent and pauses once; the next
/// round with the same list is admitted, and neither A nor B publishes or
/// sees a death or a change of that Profile or its Space. Listed again, it
/// comes back with its rows.
#[test]
fn reconcile_at_round_admission_marks_absent_and_publishes_no_death() {
    with_pair(|a, ka, b, kb, server, ops| {
        let a_rows = ordinary_rows(a);
        let b_rows = ordinary_rows(b);
        let b_view = replica::projection(b);
        let on_server = served(server);
        let without = [("Default", "Local")];
        first_admission(a, ka, &without);
        assert_eq!(availability(a, ORDINARY), Some(2));
        assert_eq!(ordinary_rows(a), a_rows);
        assert_eq!(pending_deaths(a), 0);

        // The next round with the same list is admitted, pulls and
        // publishes: no tombstone and no change of Ordinary or its Space.
        let h = admit(a, ka, &without).expect("the second round is admitted");
        pull_and_publish(a, &h, ka, server, ops);
        assert_eq!(served(server), on_server, "A published nothing");
        assert_eq!(pending_deaths(a), 0);
        assert_eq!(ordinary_rows(a), a_rows);
        assert_eq!(availability(a, ORDINARY), Some(2));

        // B pulls and sees no death and no change.
        replica::round(b, kb, server, ops, 25);
        assert_eq!(served(server), on_server, "B published nothing");
        assert_eq!(ordinary_rows(b), b_rows);
        assert_eq!(availability(b, ORDINARY), Some(0));
        assert_eq!(pending_deaths(b), 0);
        assert_eq!(replica::projection(b), b_view);

        // Listed again: one pause returns it, the next round is admitted.
        let back = [("Default", "Local"), (ORDINARY, "Work")];
        assert_eq!(
            admit(a, ka, &back).err(),
            Some(Error::SyncGate(round::Gate::MappingPaused))
        );
        assert_eq!(availability(a, ORDINARY), Some(0));
        assert_eq!(ordinary_rows(a), a_rows);
        let h = admit(a, ka, &back).expect("the round after the return is admitted");
        pull_and_publish(a, &h, ka, server, ops);
        assert_eq!(served(server), on_server);
    })
}

/// While the mapped `Ordinary` Profile is absent on replica A, replica B
/// renames its Space and a peer renames the Profile. A lands both and keeps
/// them frozen: the Profile cursor keeps its claim and holds the new name,
/// the round's name step asks no rename of a Profile that is not there, the
/// Space row is unchanged, the store validates, and A publishes nothing.
/// Listed again, the held name goes to the round's rename step.
#[test]
fn reconcile_absent_profile_freezes_incoming_changes_until_it_returns() {
    use phi_core::commands::EditSpace;
    with_pair(|a, ka, b, kb, server, ops| {
        let without = [("Default", "Local")];
        first_admission(a, ka, &without);
        let a_rows = ordinary_rows(a);
        let space: String =
            b.db.query_row(
                "SELECT local_id FROM spaces WHERE profile_id=? AND name='Ordinary Space'",
                [ORDINARY],
                |r| r.get(0),
            )
            .unwrap();
        let outcome = b
            .execute_at(
                b.token(),
                &Request {
                    store: b.token.store,
                    operation: ops.next(),
                    expected_revision: None,
                    command: Command::EditSpace(EditSpace {
                        id: phi_core::ids::LocalSpaceId::new(space.clone()).unwrap(),
                        name: Some("Renamed Space".into()),
                        color_hex: None,
                        icon_name: None,
                    }),
                },
                date(),
            )
            .unwrap();
        assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
        replica::round(b, kb, server, ops, 25);
        server.revise(&metadata_tests::profile(ORDINARY_UUID, "Renamed", 200));
        let on_server = served(server);

        // Old rule (before open point 21): the absent state did not exist.
        // New: the absent Profile resolves for its cursors, and nothing of it
        // is published or renamed natively. `pull_and_publish` fails on a
        // rename preparation.
        let h = admit(a, ka, &without).expect("the round is admitted");
        pull_and_publish(a, &h, ka, server, ops);
        assert_eq!(served(server), on_server, "A published nothing");
        assert_eq!(pending_deaths(a), 0);
        assert_eq!(ordinary_rows(a), a_rows, "the absent Profile is frozen");
        let (claim, held): (Option<String>, bool) = a
            .db
            .query_row(
                "SELECT local_claim,pending_inbound IS NOT NULL FROM entity_cursors WHERE kind=6 AND identity=CAST(? AS BLOB)",
                [ORDINARY_UUID],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(claim.as_deref(), Some(ORDINARY));
        assert!(held, "the new name waits for the Profile");
        crate::data::validate_local_subset(&a.db).unwrap();
        assert!(
            !a.pending_sync_profile_names(a.token())
                .unwrap()
                .profiles
                .iter()
                .any(|p| p.as_str() == ORDINARY_UUID),
            "no rename of a Profile that is not there"
        );

        // Listed again: one pause returns it; the next round asks the host
        // to rename the Profile to the held name.
        let back = [("Default", "Local"), (ORDINARY, "Work")];
        assert_eq!(
            admit(a, ka, &back).err(),
            Some(Error::SyncGate(round::Gate::MappingPaused))
        );
        assert_eq!(availability(a, ORDINARY), Some(0));
        let named = |a: &Store<'_, '_>| {
            a.pending_sync_profile_names(a.token())
                .unwrap()
                .profiles
                .iter()
                .any(|p| p.as_str() == ORDINARY_UUID)
        };
        assert!(named(a), "the held name goes to the host's rename step");
        // The Space edit that waited for its Profile lands with the next
        // round, and A still publishes nothing of its own.
        let h = admit(a, ka, &back).expect("the round after the return is admitted");
        pull_and_publish(a, &h, ka, server, ops);
        let name: String =
            a.db.query_row(
                "SELECT group_concat(name) FROM spaces WHERE profile_id=?",
                [ORDINARY],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(name, "Renamed Space");
        assert_eq!(pending_deaths(a), 0);
    })
}

/// Replica A edits the `Ordinary` Space and has not published the edit when
/// the Profile leaves the device. While it is absent the edit waits: A's
/// rounds publish nothing of it. Listed again, A publishes the edit and B
/// gets it.
#[test]
fn reconcile_absent_profile_holds_an_unsent_space_edit_until_it_returns() {
    use phi_core::commands::EditSpace;
    with_pair(|a, ka, b, kb, server, ops| {
        let space: String =
            a.db.query_row(
                "SELECT local_id FROM spaces WHERE profile_id=? AND name='Ordinary Space'",
                [ORDINARY],
                |r| r.get(0),
            )
            .unwrap();
        let outcome = a
            .execute_at(
                a.token(),
                &Request {
                    store: a.token.store,
                    operation: ops.next(),
                    expected_revision: None,
                    command: Command::EditSpace(EditSpace {
                        id: phi_core::ids::LocalSpaceId::new(space).unwrap(),
                        name: Some("Edited offline".into()),
                        color_hex: None,
                        icon_name: None,
                    }),
                },
                date(),
            )
            .unwrap();
        assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
        let on_server = served(server);
        let without = [("Default", "Local")];
        first_admission(a, ka, &without);
        let h = admit(a, ka, &without).expect("the round is admitted");
        pull_and_publish(a, &h, ka, server, ops);
        assert_eq!(served(server), on_server, "the edit waits for its Profile");

        let back = [("Default", "Local"), (ORDINARY, "Work")];
        assert_eq!(
            admit(a, ka, &back).err(),
            Some(Error::SyncGate(round::Gate::MappingPaused))
        );
        let h = admit(a, ka, &back).expect("the round after the return is admitted");
        pull_and_publish(a, &h, ka, server, ops);
        assert_ne!(served(server), on_server, "the edit is published");
        replica::round(b, kb, server, ops, 25);
        let names: String =
            b.db.query_row(
                "SELECT group_concat(name) FROM spaces WHERE profile_id=?",
                [ORDINARY],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(names, "Edited offline");
    })
}

/// A second difference after a reconciliation: a native Profile that the
/// store does not know appears on replica A. The admission pauses once and
/// takes it in as an ordinary unmapped Profile; the following rounds stay
/// paused by the existing mapping rule (an available unmapped Profile) until
/// it is registered. Nothing is published, and B sees nothing.
#[test]
fn reconcile_at_round_admission_takes_in_a_new_profile_and_the_mapping_rule_pauses() {
    with_pair(|a, ka, b, kb, server, ops| {
        let a_rows = ordinary_rows(a);
        let b_view = replica::projection(b);
        let on_server = served(server);
        let newcomer = [
            ("Default", "Local"),
            ("Newcomer", "New"),
            (ORDINARY, "Work"),
        ];
        first_admission(a, ka, &newcomer);
        assert_eq!(availability(a, "Newcomer"), Some(0));
        assert_eq!(
            a.db.query_row(
                "SELECT count(*) FROM profile_mappings WHERE local_id='Newcomer'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        let rows = |store: &Store<'_, '_>| -> Vec<(String, i64, i64)> {
            store
                .db
                .prepare("SELECT local_id,availability,revision FROM profiles ORDER BY local_id")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        for _ in 0..2 {
            let before = rows(a);
            assert_eq!(
                admit(a, ka, &newcomer).err(),
                Some(Error::SyncGate(round::Gate::MappingPaused))
            );
            assert_eq!(rows(a), before, "the same list changes no Profile row");
        }
        assert_eq!(ordinary_rows(a), a_rows);
        assert_eq!(served(server), on_server);
        replica::round(b, kb, server, ops, 25);
        assert_eq!(replica::projection(b), b_view);
    })
}

/// The maintenance pass's inventory follows the native list at the start of
/// the pass: an outside Profile is taken in as an ordinary unmapped row, and
/// the pass goes on with the list. Old rule (M4): the inventory refused the
/// list with `SyncGate(MappingPaused)` and wrote nothing.
#[test]
fn reconcile_at_the_maintenance_inventory_takes_in_an_outside_profile() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let a = store
        .begin_profile_maintenance(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    let rows = [("Default", "Local"), ("Outside", "Made outside the core")];
    let update = store
        .finish_profile_maintenance_inventory(a, InventoryResult::Observed(listed(&rows)), 0)
        .unwrap();
    assert!(update.inventory.is_none(), "the list was accepted");
    assert_eq!(availability(&store, "Outside"), Some(0));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM profile_mappings WHERE local_id='Outside'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
}
