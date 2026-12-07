//! M4 coverage cells, second pass (2026-11-04), cell 1: A7 rank-only change for
//! Spaces across replicas (design-review.md A7 "rank-only change";
//! metadata-state.md "Explicit strip reorder contract").
//!
//! Replica A reorders the visible Space strip with `ReorderSpaces`, which
//! publishes a rank-only change, while replica B concurrently edits the
//! content of a Space. Both device orders, page limits 1 and 25, and both a
//! disjoint edit and an edit of the very Space whose rank moved, end at the
//! strict replica fixed point with the physical strip, ranks and content equal
//! on every replica.
use super::replica_harness::{self as replica, Operations, Service};
use super::*;
use phi_core::{
    commands::{CreateSpace, EditSpace},
    ids::{LocalProfileId, LocalSpaceId},
    wire::{EntityKind, PhiEntity, SpaceEntity, commits, value},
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
fn create_space(store: &mut Store<'_, '_>, ops: &mut Operations, name: &str, wall: i64) -> String {
    let outcome = command(
        store,
        ops,
        Command::CreateSpace(CreateSpace {
            profile: LocalProfileId::new("Default".into()).unwrap(),
            name: name.into(),
            color_hex: "#123".into(),
            icon_name: "work".into(),
            root_title: "Bookmarks".into(),
            after: None,
        }),
        wall,
    );
    let Outcome::SpaceCreated { id, .. } = outcome else {
        panic!("space create {outcome:?}")
    };
    id.as_str().to_string()
}
/// The visible persistent strip in physical order, as account identities:
/// the mapped global identity, or the reserved `default-space` identity of
/// the default row (metadata-state.md "Explicit strip reorder contract": the
/// complete visible persistent strip, excluding runtime Incognito).
fn strip(store: &Store<'_, '_>) -> Vec<Vec<u8>> {
    store
        .db
        .prepare("SELECT CASE WHEN s.local_id='default-space' THEN CAST('default-space' AS BLOB) ELSE m.global_uuid END FROM spaces s LEFT JOIN space_mappings m ON m.local_ref_kind=1 AND m.local_ref_id=s.local_id WHERE s.visibility=0 AND s.local_id<>'incognito-space' AND s.local_id NOT LIKE 'space.incognito%' ORDER BY s.display_order,s.local_id")
        .unwrap()
        .query_map([], |r| r.get::<_, Option<Vec<u8>>>(0))
        .unwrap()
        .map(|r| r.unwrap().expect("every visible Space is mapped once settled"))
        .collect()
}
fn local_of(store: &Store<'_, '_>, global: &[u8]) -> LocalSpaceId {
    if global == b"default-space" {
        return LocalSpaceId::new("default-space".into()).unwrap();
    }
    let local: String = store
        .db
        .query_row(
            "SELECT local_ref_id FROM space_mappings WHERE local_ref_kind=1 AND global_uuid=?",
            [global],
            |r| r.get(0),
        )
        .unwrap();
    LocalSpaceId::new(local).unwrap()
}
fn global_of(store: &Store<'_, '_>, local: &str) -> Vec<u8> {
    store
        .db
        .query_row(
            "SELECT global_uuid FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=?",
            [local],
            |r| r.get(0),
        )
        .unwrap()
}
/// Local name of the Space with this global identity.
fn name_of(store: &Store<'_, '_>, global: &[u8]) -> String {
    store
        .db
        .query_row(
            "SELECT s.name FROM spaces s JOIN space_mappings m ON m.local_ref_kind=1 AND m.local_ref_id=s.local_id WHERE m.global_uuid=?",
            [global],
            |r| r.get(0),
        )
        .unwrap()
}
/// The service's live Space entities by identity.
fn service_spaces(server: &Service) -> std::collections::BTreeMap<Vec<u8>, SpaceEntity> {
    server
        .entities(commits::Kind::Space)
        .into_iter()
        .map(|e| {
            let Some(EntityKind::Space(s)) = e.kind else {
                panic!("Space")
            };
            (s.space_uuid.as_bytes().to_vec(), s)
        })
        .collect()
}
/// The effective local rank (local intent, else completed projection) of the
/// Space with this account identity.
fn local_rank(store: &Store<'_, '_>, global: &[u8]) -> Option<phi_core::wire::SettingValue> {
    crate::data::space_content::rank(&store.db, local_of(store, global).as_str()).unwrap()
}
/// Space entries (tag, decoded entity) and conflict replies of deliveries
/// from index `from` on.
fn delivered_spaces(server: &Service, from: usize) -> (Vec<(String, SpaceEntity)>, usize) {
    let mut spaces = Vec::new();
    let mut conflicts = 0;
    for d in &server.deliveries[from..] {
        conflicts += d.replies.iter().filter(|r| r.code == 2).count();
        let request = commits::Request::restore(&d.body).unwrap();
        for e in request.entries() {
            if e.kind != commits::Kind::Space {
                continue;
            }
            let ciphertext = commits::encrypted_payload(e.specifics.as_ref().unwrap()).unwrap();
            let payload = phi_core::keys::open_symmetric(
                ciphertext,
                &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
            )
            .unwrap();
            let Some(EntityKind::Space(s)) = PhiEntity::decode(payload.expose()).unwrap().kind
            else {
                panic!("Space")
            };
            spaces.push((d.device.clone(), s));
        }
    }
    (spaces, conflicts)
}
/// The harness round's publication loop on an already open round: a service
/// conflict drains the pull and the merged change is retried.
fn publish_open(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
    limit: usize,
) {
    use crate::data::sync::publish::{self, Preparation};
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
                replica::pull_remaining(store, h, private, server, limit)
            }
            other => panic!("unexpected commit result: {other:?}"),
        }
    }
    panic!("publication did not drain")
}
fn without_rank_and_name(s: &SpaceEntity) -> SpaceEntity {
    SpaceEntity {
        rank: None,
        name: None,
        ..s.clone()
    }
}

/// A7 rank-only change for Spaces. Rules asserted:
/// - sync-design.md "Merge units": "field LWW for settings/Spaces/Profile
///   name". A rank-only reorder and a concurrent content edit touch different
///   fields, so both survive, whichever device publishes first.
/// - metadata-state.md "Explicit strip reorder contract": "A real reorder
///   writes the requested raw sort/display positions without changing Space
///   dates. User Space ranks use the existing minimal rank allocator" and
///   "remote strip projection uses the current effective rank of every
///   participating cursor, so an unrelated arrival cannot undo a newer local
///   reorder."
///
/// The reorder republishes only the re-ranked Space and changes only its rank.
/// A disjoint edit meets no service conflict. An edit of the re-ranked Space
/// meets exactly one real CAS conflict (both devices changed that entity),
/// whose drained pull merges both fields; no rejection, repair or held input
/// remains at the strict fixed point.
#[test]
fn cov2_space_rank_only_reorder_and_concurrent_content_edit_converge() {
    for limit in [1, 25] {
        for reorder_first in [true, false] {
            for edit_moved in [false, true] {
                run(limit, reorder_first, edit_moved);
            }
        }
    }
}

fn run(limit: usize, reorder_first: bool, edit_moved: bool) {
    let ctx = format!("limit={limit} reorder_first={reorder_first} edit_moved={edit_moved}");
    let fa = Fixture::new_replica("account", [171; 16]);
    let fb = Fixture::new_replica("account", [172; 16]);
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

    // Three user Spaces created by A, published and ranked, visible on every
    // replica (the seeded account `default-space` keeps its logical
    // attachment without a physical strip row in these fixtures).
    let names = ["one", "two", "three"];
    let locals: Vec<String> = names
        .iter()
        .enumerate()
        .map(|(n, name)| create_space(&mut a, &mut ops, name, 1_000_010 + n as i64))
        .collect();
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
    let globals: Vec<Vec<u8>> = locals.iter().map(|local| global_of(&a, local)).collect();
    let name = |g: &[u8]| names[globals.iter().position(|x| x == g).unwrap()];
    let before = strip(&a);
    let created: Vec<Vec<u8>> = before
        .iter()
        .filter(|g| globals.contains(g))
        .cloned()
        .collect();
    assert_eq!(created, globals, "{ctx}: creation order in {before:?}");
    assert_eq!(strip(&b), before, "{ctx}");
    let published = service_spaces(&server);
    assert_eq!(published.len(), 4, "{ctx}: default plus three");

    // A moves its last created Space to the front of the complete visible
    // strip.
    let mut wanted: Vec<Vec<u8>> = before
        .iter()
        .filter(|g| **g != globals[2])
        .cloned()
        .collect();
    wanted.insert(0, globals[2].clone());
    assert_ne!(wanted, before, "{ctx}");
    let ids: Vec<LocalSpaceId> = wanted.iter().map(|g| local_of(&a, g)).collect();
    let ranks: Vec<_> = before.iter().map(|g| local_rank(&a, g)).collect();
    let outcome = command(&mut a, &mut ops, Command::ReorderSpaces(ids), 2_000_000);
    assert!(matches!(outcome, Outcome::Changed(_)), "{ctx}: {outcome:?}");
    assert_eq!(strip(&a), wanted, "{ctx}: local strip");
    // The minimal allocator re-ranks exactly the moved Space.
    let reranked: Vec<Vec<u8>> = before
        .iter()
        .zip(&ranks)
        .filter(|(g, old)| local_rank(&a, g) != **old)
        .map(|(g, _)| g.clone())
        .collect();
    assert_eq!(reranked, vec![globals[2].clone()], "{ctx}: re-ranked");
    let moved = globals[2].clone();
    let edited = if edit_moved {
        moved.clone()
    } else {
        globals[0].clone()
    };

    // B, unaware of the reorder, renames one Space.
    let target = local_of(&b, &edited);
    let outcome = command(
        &mut b,
        &mut ops,
        Command::EditSpace(EditSpace {
            id: target,
            name: Some("edited by B".into()),
            color_hex: None,
            icon_name: None,
        }),
        2_000_100,
    );
    assert!(matches!(outcome, Outcome::Changed(_)), "{ctx}: {outcome:?}");

    let from = server.deliveries.len();
    let (first, kf, second, ks) = if reorder_first {
        (&mut a, &ka, &mut b, &kb)
    } else {
        (&mut b, &kb, &mut a, &ka)
    };
    // The second device opens its round (drained pull) before the first
    // device's change reaches the service, so both changes are concurrent.
    let open = replica::pull(second, ks, &server, limit);
    let sent = replica::round(first, kf, &mut server, &mut ops, limit);
    assert!(sent > 0, "{ctx}: first device published nothing");
    let (first_spaces, first_conflicts) = delivered_spaces(&server, from);
    assert_eq!(first_conflicts, 0, "{ctx}");
    assert_eq!(first_spaces.len(), 1, "{ctx}: {first_spaces:?}");
    let middle = server.deliveries.len();
    publish_open(second, &open, ks, &mut server, &mut ops, limit);
    let (second_spaces, second_conflicts) = delivered_spaces(&server, middle);
    // A disjoint edit never conflicts; the same entity conflicts exactly once
    // (a real CAS conflict), then the merged retry is accepted.
    assert_eq!(
        second_conflicts,
        usize::from(edit_moved),
        "{ctx}: conflicts {second_spaces:?}"
    );
    // A's device is the one that published first or second, by the order.
    let a_device = if reorder_first {
        &first_spaces[0].0
    } else {
        &second_spaces[0].0
    };
    let reorder: Vec<&SpaceEntity> = first_spaces
        .iter()
        .chain(&second_spaces)
        .filter(|(device, s)| device == a_device && s.space_uuid.as_bytes() == moved.as_slice())
        .map(|(_, s)| s)
        .collect();
    assert!(
        !reorder.is_empty(),
        "{ctx}: the re-ranked Space was published"
    );
    for s in &reorder {
        // The reorder changes only the rank (and carries B's name once merged).
        assert_eq!(
            without_rank_and_name(s),
            without_rank_and_name(&published[&moved]),
            "{ctx}: the reorder changed a field other than rank"
        );
        assert_ne!(s.rank, published[&moved].rank, "{ctx}: rank unchanged");
    }
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);

    // Ranks and content converge: the requested strip, B's edit, one rank
    // change, and every other field as published before.
    let after = service_spaces(&server);
    assert_eq!(after.len(), 4, "{ctx}");
    for (identity, s) in &after {
        let old = &published[identity];
        if *identity == edited {
            assert_eq!(value(&s.name).str(), "edited by B", "{ctx}");
        } else {
            assert_eq!(s.name, old.name, "{ctx}");
        }
        if *identity == moved {
            assert_ne!(s.rank, old.rank, "{ctx}");
        } else {
            assert_eq!(s.rank, old.rank, "{ctx}: an unmoved Space was re-ranked");
        }
        assert_eq!(
            without_rank_and_name(s),
            without_rank_and_name(old),
            "{ctx}"
        );
    }
    for (store, who) in [(&a, "A"), (&b, "B")] {
        assert_eq!(strip(store), wanted, "{ctx} {who}: physical strip");
        for g in &globals {
            let expected = if *g == edited { "edited by B" } else { name(g) };
            assert_eq!(name_of(store, g), expected, "{ctx} {who}");
        }
    }
    // The settled state survives reopen unchanged.
    drop(a);
    drop(b);
    let a = Store::open(&mut ca, &fa.path).unwrap();
    let b = Store::open(&mut cb, &fb.path).unwrap();
    assert_eq!(strip(&a), wanted, "{ctx}: reopened A");
    assert_eq!(strip(&b), wanted, "{ctx}: reopened B");
    replica::assert_converged(&[&a, &b], &ctx);
}
