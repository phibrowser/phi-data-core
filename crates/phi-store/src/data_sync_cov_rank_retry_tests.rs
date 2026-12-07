//! M4 coverage cells COV-3 (A7 rank-only replica change) and COV-4 (replica-level
//! A3 conflicting-body retry beyond Settings), through independent replica Stores
//! and the synthetic service.
use super::replica_harness::{self as replica, Operations, Service};
use super::*;
use phi_core::{
    bookmarks::{
        creation::{CreateBookmark, CreateFolder, UrlInput},
        deletion::DeleteRequest,
        movement::{Destination, MoveRequest, Owner, Parent, Selection},
    },
    commands::{EmptyTitle, RenameBookmark, SpaceRef},
    ids::{Generation, LocalProfileId},
    pins,
    rank::StoredRank,
    text::source_order,
    wire::{EntityKind, PhiEntity, commits, value},
};
use std::cmp::Ordering as Order;

const BOOKMARK: i64 = 3;
const PIN: i64 = 4;

fn command_with(
    store: &mut Store<'_, '_>,
    operation: OperationId,
    expected_revision: Option<StoreRevision>,
    command: Command,
    wall: i64,
) -> Result<Outcome, Error> {
    let request = Request {
        store: store.token.store,
        operation,
        expected_revision,
        command,
    };
    store.execute_at(
        store.token(),
        &request,
        LocalTimestamp::from_unix_milliseconds(wall),
    )
}
fn command(
    store: &mut Store<'_, '_>,
    ops: &mut Operations,
    command: Command,
    wall: i64,
) -> Outcome {
    command_with(store, ops.next(), None, command, wall).unwrap()
}
fn changed(outcome: Outcome, what: &str) {
    assert!(
        matches!(outcome, Outcome::Changed(_)),
        "{what}: {outcome:?}"
    );
}
fn owner() -> Owner {
    Owner {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: SpaceRef::Default,
    }
}
fn gen0() -> Generation {
    Generation::new(0).unwrap()
}
/// Removes the fixture's seeded Bookmark and sets the App Pin scope, as the
/// six-kind replica witness does.
fn prepare(f: &Fixture) {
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
fn service(a: &Store<'_, '_>) -> Service {
    let mut server = Service::default();
    server.seed_profile(a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    server
}

/// Synced identities of the shared items: one folder, `n` Bookmarks in it and
/// `n` unpaired App Pins, all in creation order.
struct Items {
    folder: Vec<u8>,
    bookmarks: Vec<Vec<u8>>,
    pins: Vec<Vec<u8>>,
}
/// The creator's local IDs; synced identities exist after publication.
struct Created {
    folder: String,
    bookmarks: Vec<String>,
    pins: Vec<String>,
}
fn create(store: &mut Store<'_, '_>, ops: &mut Operations, n: usize) -> Created {
    let Outcome::Created { ids, .. } = command(
        store,
        ops,
        Command::CreateFolder(CreateFolder {
            title: "rank folder".into(),
            destination: Destination {
                owner: owner(),
                parent: Parent::UseRoot,
            },
            index: Some(0),
        }),
        1_000_000,
    ) else {
        panic!("folder")
    };
    let folder = ids[0].clone();
    let mut bookmarks = vec![];
    for i in 0..n {
        let Outcome::Created { ids, .. } = command(
            store,
            ops,
            Command::CreateBookmark(CreateBookmark {
                extra_panes: Vec::new(),
                title: Some(format!("bookmark {i}")),
                url: UrlInput::Serialized(format!("https://rank.test/bookmark/{i}")),
                destination: Destination {
                    owner: owner(),
                    parent: Parent::Explicit(folder.clone()),
                },
                index: Some(i as i64),
                empty_title: EmptyTitle::UseUrl,
                secondary: None,
                assets: [None, None],
            }),
            1_000_010 + i as i64,
        ) else {
            panic!("bookmark")
        };
        bookmarks.push(ids[0].as_str().to_string());
    }
    let Outcome::Created { ids, .. } = command(
        store,
        ops,
        Command::CreatePins(pins::Create {
            owner: pins::Owner::App,
            scope_generation: gen0(),
            entries: (0..n)
                .map(|i| pins::NewPin {
                    panes: Vec::new(),
                    title: format!("pin {i}"),
                    url: UrlInput::Serialized(format!("https://rank.test/pin/{i}")),
                    partner: None,
                    layout: None,
                })
                .collect(),
            index: Some(0),
        }),
        1_000_100,
    ) else {
        panic!("pins")
    };
    Created {
        folder: folder.as_str().to_string(),
        bookmarks,
        pins: ids.iter().map(|id| id.as_str().to_string()).collect(),
    }
}
fn identity(store: &Store<'_, '_>, kind: i64, local: &str) -> Vec<u8> {
    store
        .db
        .query_row(
            "SELECT identity FROM entity_cursors WHERE kind=? AND local_claim=?",
            rusqlite::params![kind, local],
            |r| r.get(0),
        )
        .unwrap()
}
fn resolve(store: &Store<'_, '_>, c: &Created) -> Items {
    Items {
        folder: identity(store, BOOKMARK, &c.folder),
        bookmarks: c
            .bookmarks
            .iter()
            .map(|l| identity(store, BOOKMARK, l))
            .collect(),
        pins: c.pins.iter().map(|l| identity(store, PIN, l)).collect(),
    }
}
fn claim(store: &Store<'_, '_>, kind: i64, identity: &[u8]) -> Option<String> {
    store
        .db
        .query_row(
            "SELECT local_claim FROM entity_cursors WHERE kind=? AND identity=?",
            rusqlite::params![kind, identity],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
        .flatten()
}
fn local(store: &Store<'_, '_>, kind: i64, identity: &[u8]) -> LocalTabId {
    LocalTabId::new(claim(store, kind, identity).expect("live local claim")).unwrap()
}
fn list(items: &Items, kind: i64) -> &[Vec<u8>] {
    if kind == BOOKMARK {
        &items.bookmarks
    } else {
        &items.pins
    }
}
fn permute(items: &[Vec<u8>], order: &[usize]) -> Vec<Vec<u8>> {
    order.iter().map(|&i| items[i].clone()).collect()
}

/// Physical sibling order as the native adapter stores it: synced identities
/// ordered by `local_index`, with the indices themselves, and the number of
/// physical rows in the group (claimed or not). Bookmarks are the folder's
/// children, Pins the App-owned Pin rows.
fn physical(store: &Store<'_, '_>, kind: i64, folder: &[u8]) -> (Vec<Vec<u8>>, Vec<i64>, i64) {
    let group = if kind == BOOKMARK {
        "t.parent_id=(SELECT local_claim FROM entity_cursors WHERE kind=3 AND identity=?1)"
    } else {
        "t.row_kind=3 AND t.pin_owner_kind=0 AND ?1 IS NOT NULL"
    };
    let rows: Vec<(Vec<u8>, i64)> = store
        .db
        .prepare(&format!("SELECT c.identity,t.local_index FROM tab_rows t JOIN entity_cursors c ON c.kind={kind} AND c.local_claim=t.local_id WHERE {group} ORDER BY t.local_index,t.local_id"))
        .unwrap()
        .query_map([folder], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let total = store
        .db
        .query_row(
            &format!("SELECT count(*) FROM tab_rows t WHERE {group}"),
            [folder],
            |r| r.get(0),
        )
        .unwrap();
    let (order, indices) = rows.into_iter().unzip();
    (order, indices, total)
}
/// Accepted current rank of a live row (value, stamp).
fn rank(store: &Store<'_, '_>, kind: i64, identity: &[u8]) -> (String, i64) {
    let bytes: Vec<u8> = store
        .db
        .query_row(
            "SELECT t.rank FROM tab_rows t JOIN entity_cursors c ON c.local_claim=t.local_id WHERE c.kind=? AND c.identity=?",
            rusqlite::params![kind, identity],
            |r| r.get(0),
        )
        .unwrap();
    let rank = StoredRank::decode(&bytes).unwrap();
    (rank.legal_value().unwrap().to_string(), rank.stamp())
}
/// Reconciled entity of a live row, and its content stamp column.
fn entity(store: &Store<'_, '_>, kind: i64, identity: &[u8]) -> (PhiEntity, Option<i64>) {
    let (payload, stamp): (Vec<u8>, Option<i64>) = store
        .db
        .query_row(
            "SELECT c.reconciled_payload,t.content_stamp FROM entity_cursors c JOIN tab_rows t ON t.local_id=c.local_claim WHERE c.kind=? AND c.identity=?",
            rusqlite::params![kind, identity],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    (PhiEntity::decode(&payload).unwrap(), stamp)
}
fn without_rank(mut e: PhiEntity) -> PhiEntity {
    match &mut e.kind {
        Some(EntityKind::Bookmark(b)) => b.rank = None,
        Some(EntityKind::PinTab(p)) => p.rank = None,
        other => panic!("unexpected entity {other:?}"),
    }
    e
}
fn title(e: &PhiEntity) -> String {
    match &e.kind {
        Some(EntityKind::Bookmark(b)) => value(&b.title).str().to_string(),
        Some(EntityKind::PinTab(p)) => value(&p.title).str().to_string(),
        other => panic!("unexpected entity {other:?}"),
    }
}
fn wire_rank(e: &PhiEntity) -> String {
    match &e.kind {
        Some(EntityKind::Bookmark(b)) => value(&b.rank).str().to_string(),
        Some(EntityKind::PinTab(p)) => value(&p.rank).str().to_string(),
        other => panic!("unexpected entity {other:?}"),
    }
}
/// Tie key per kind for equal ranks. Pins: "ties use normalized lineage"
/// (sync-design.md "Pin physical materialization"). Bookmarks: sync-design.md
/// "Physical sibling sorting" orders by rank only; the materializer
/// (phi-core bookmark_materialization.rs) breaks ties by Bookmark UUID source
/// order, the `(rank, uuid)` rule metadata-state.md states for Spaces.
fn tie_key(store: &Store<'_, '_>, kind: i64, identity: &[u8]) -> String {
    if kind == BOOKMARK {
        String::from_utf8(identity.to_vec()).unwrap()
    } else {
        let lineage: Vec<u8> = store
            .db
            .query_row(
                "SELECT t.pin_lineage FROM tab_rows t JOIN entity_cursors c ON c.local_claim=t.local_id WHERE c.kind=4 AND c.identity=?",
                [identity],
                |r| r.get(0),
            )
            .unwrap();
        phi_core::pin_identity::local_lineage_key(&String::from_utf8(lineage).unwrap())
    }
}
/// Every replica stores exactly `expected` as its dense physical order, the
/// order is strictly increasing in `(rank, tie key)` of the accepted ranks,
/// and each reconciled wire rank equals the accepted rank.
fn assert_order(
    stores: &[&Store<'_, '_>],
    kind: i64,
    items: &Items,
    expected: &[Vec<u8>],
    ctx: &str,
) {
    for (i, store) in stores.iter().enumerate() {
        let (order, indices, total) = physical(store, kind, &items.folder);
        assert_eq!(
            order, expected,
            "{ctx}: replica {i} kind {kind} physical order"
        );
        assert_eq!(
            total,
            order.len() as i64,
            "{ctx}: replica {i} kind {kind} no unclaimed physical row"
        );
        assert_eq!(
            indices,
            (0..order.len() as i64).collect::<Vec<_>>(),
            "{ctx}: replica {i} kind {kind} dense indices"
        );
        let keys: Vec<(String, String)> = order
            .iter()
            .map(|id| (rank(store, kind, id).0, tie_key(store, kind, id)))
            .collect();
        for pair in keys.windows(2) {
            let ord = source_order(&pair[0].0, &pair[1].0)
                .then_with(|| source_order(&pair[0].1, &pair[1].1));
            assert_eq!(
                ord,
                Order::Less,
                "{ctx}: replica {i} kind {kind} (rank, tie) order {keys:?}"
            );
        }
        for id in &order {
            assert_eq!(
                wire_rank(&entity(store, kind, id).0),
                rank(store, kind, id).0,
                "{ctx}: replica {i} reconciled rank equals the accepted rank"
            );
        }
    }
}
/// A rank-only move: same parent/owner, a new position. Bookmarks use
/// `MoveBookmarks` (index in the original sibling list); Pins use same-owner
/// `TransferPin`, the Pin reorder command (index counts the source row).
fn rank_move(
    store: &mut Store<'_, '_>,
    ops: &mut Operations,
    kind: i64,
    items: &Items,
    id: &[u8],
    index: i64,
    wall: i64,
) {
    let id = local(store, kind, id);
    let command_ = if kind == BOOKMARK {
        Command::MoveBookmarks(MoveRequest {
            selection: Selection::new(vec![id]).unwrap(),
            source: owner(),
            destination: Destination {
                owner: owner(),
                parent: Parent::Explicit(local(store, BOOKMARK, &items.folder)),
            },
            index: Some(index),
        })
    } else {
        Command::TransferPin(pins::TransferRequest {
            transfer: pins::Transfer {
                id,
                source: pins::Owner::App,
                target: pins::Owner::App,
                partner_hint: None,
                index,
                index_includes_source: true,
            },
            scope_generation: gen0(),
        })
    };
    changed(
        command(store, ops, command_, wall),
        &format!("kind {kind} rank-only move"),
    );
}
/// Live rows' reconciled entity and content stamp, per kind and identity.
type Content = Vec<(i64, Vec<u8>, PhiEntity, Option<i64>)>;
fn content(store: &Store<'_, '_>, items: &Items) -> Content {
    let mut out = vec![];
    for kind in [BOOKMARK, PIN] {
        for id in list(items, kind) {
            let (e, stamp) = entity(store, kind, id);
            out.push((kind, id.clone(), e, stamp));
        }
    }
    out
}
fn server_id(store: &Store<'_, '_>, kind: i64, identity: &[u8]) -> String {
    store
        .db
        .query_row(
            "SELECT server_id FROM entity_cursors WHERE kind=? AND identity=?",
            rusqlite::params![kind, identity],
            |r| r.get(0),
        )
        .unwrap()
}
fn service_version(
    server: &Service,
    store: &Store<'_, '_>,
    kind: i64,
    identity: &[u8],
) -> (u64, bool) {
    let id = server_id(store, kind, identity);
    let row = server.rows.values().find(|r| r.id == id).unwrap();
    (row.version, row.deleted)
}
fn versions(server: &Service, store: &Store<'_, '_>, items: &Items) -> Vec<(u64, bool)> {
    let mut out = vec![];
    for kind in [BOOKMARK, PIN] {
        for id in list(items, kind) {
            out.push(service_version(server, store, kind, id));
        }
    }
    out
}

/// Publishes A's pending work first, then B's. When B's work touches an
/// entity A just published, B's first commit meets the service conflict
/// (code 2, `PullRequired`), B drains the pull and retries until accepted;
/// `conflict` states whether that must happen.
#[allow(clippy::too_many_arguments)]
fn publish_with_conflict(
    a: &mut Store<'_, '_>,
    ha: &sync::Handle,
    ka: &DevicePrivateKey,
    b: &mut Store<'_, '_>,
    hb: &sync::Handle,
    kb: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
    limit: usize,
    conflict: bool,
    ctx: &str,
) {
    let mut published = 0;
    while let Some(attempt) = replica::next(a, ha, ka, ops) {
        let body = server.commit(attempt.device_id(), attempt.body());
        assert_eq!(
            replica::accept(a, attempt, &body),
            sync::publish::Progress::Accepted,
            "{ctx}: A publishes first"
        );
        published += 1;
        assert!(published < 8, "{ctx}: A publication loop");
    }
    let mut conflicts = 0;
    while let Some(attempt) = replica::next(b, hb, kb, ops) {
        let body = server.commit(attempt.device_id(), attempt.body());
        match replica::accept(b, attempt, &body) {
            sync::publish::Progress::Accepted => {}
            sync::publish::Progress::PullRequired => {
                conflicts += 1;
                replica::pull_remaining(b, hb, kb, server, limit);
            }
            other => panic!("{ctx}: unexpected B commit result {other:?}"),
        }
        assert!(conflicts < 8, "{ctx}: B conflict loop");
    }
    assert_eq!(
        conflicts > 0,
        conflict,
        "{ctx}: B's commit met a service conflict"
    );
}

/// Two replicas of one account with separate files, locks and device keys.
macro_rules! two_replicas {
    ($fa:ident, $fb:ident, $la:ident, $lb:ident, $ca:ident, $cb:ident, $a:ident, $b:ident, $ka:ident, $kb:ident, $seed:expr) => {
        let $fa = Fixture::new_replica("account", [$seed; 16]);
        let $fb = Fixture::new_replica("account", [$seed + 1; 16]);
        prepare(&$fa);
        prepare(&$fb);
        let mut $la = locking::AccountLock::acquire(&$fa.dir).unwrap();
        let mut $lb = locking::AccountLock::acquire(&$fb.dir).unwrap();
        let mut $ca = ControlStore::open(&mut $la, &$fa.identity).unwrap();
        let mut $cb = ControlStore::open(&mut $lb, &$fb.identity).unwrap();
        let mut $a = Store::open(&mut $ca, &$fa.path).unwrap();
        let mut $b = Store::open(&mut $cb, &$fb.path).unwrap();
        let $ka = replica::initialize(&mut $a, $seed);
        let $kb = replica::initialize(&mut $b, $seed + 1);
    };
}

/// COV-3a (design-review.md A7 "rank-only change"): a rank-only move of one
/// Bookmark and one Pin on a non-creating replica converges to the same dense
/// physical order on all three replicas (sync-design.md "Physical sibling
/// sorting", "Pin physical materialization"). Only the moved item's rank
/// changes: its other fields, their stamps and the content stamp column are
/// untouched everywhere, and the unmoved siblings keep their exact payloads and
/// service versions (minimal rank reassignment).
#[test]
fn cov_rank_only_move_converges_physical_order_on_every_replica() {
    for limit in [1, 25] {
        let fs: Vec<_> = (0..3u8)
            .map(|i| Fixture::new_replica("account", [201 + i; 16]))
            .collect();
        for f in &fs {
            prepare(f);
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
        let mut server = service(&a);
        let mut ops = Operations::default();
        let created = create(&mut a, &mut ops, 4);
        replica::settle_all(
            &mut [&mut a, &mut b, &mut c],
            &keys,
            &[0, 1, 2],
            &mut server,
            &mut ops,
            limit,
        );
        let items = resolve(&a, &created);
        let ctx = format!("limit={limit}");
        for kind in [BOOKMARK, PIN] {
            assert_order(&[&a, &b, &c], kind, &items, list(&items, kind), &ctx);
        }
        let before: Vec<Content> = [&a, &b, &c].iter().map(|s| content(s, &items)).collect();
        let base = versions(&server, &a, &items);
        // Replica B moves item 0 of each collection to the end.
        for kind in [BOOKMARK, PIN] {
            let id = list(&items, kind)[0].clone();
            rank_move(&mut b, &mut ops, kind, &items, &id, 4, 3_000_000 + kind);
        }
        let expected = [1, 2, 3, 0];
        for kind in [BOOKMARK, PIN] {
            assert_eq!(
                physical(&b, kind, &items.folder).0,
                permute(list(&items, kind), &expected),
                "{ctx}: the mover's local order"
            );
        }
        replica::settle_all(
            &mut [&mut a, &mut b, &mut c],
            &keys,
            &[0, 1, 2],
            &mut server,
            &mut ops,
            limit,
        );
        for kind in [BOOKMARK, PIN] {
            assert_order(
                &[&a, &b, &c],
                kind,
                &items,
                &permute(list(&items, kind), &expected),
                &ctx,
            );
        }
        let moved = [items.bookmarks[0].clone(), items.pins[0].clone()];
        for (r, s) in [&a, &b, &c].iter().enumerate() {
            let after = content(s, &items);
            assert_eq!(after.len(), before[r].len());
            for (o, n) in before[r].iter().zip(&after) {
                assert_eq!((o.0, &o.1), (n.0, &n.1));
                if moved.contains(&n.1) {
                    assert_ne!(
                        wire_rank(&o.2),
                        wire_rank(&n.2),
                        "{ctx}: replica {r} moved rank changed"
                    );
                    assert_eq!(
                        without_rank(o.2.clone()),
                        without_rank(n.2.clone()),
                        "{ctx}: replica {r} rank-only change keeps every other field and stamp"
                    );
                } else {
                    assert_eq!(o.2, n.2, "{ctx}: replica {r} unmoved sibling untouched");
                }
                assert_eq!(o.3, n.3, "{ctx}: replica {r} content stamp untouched");
            }
        }
        for (n, (old, new)) in base.iter().zip(&versions(&server, &a, &items)).enumerate() {
            if n % 4 == 0 {
                assert!(
                    new.0 > old.0 && !new.1,
                    "{ctx}: moved item republished live"
                );
            } else {
                assert_eq!(old, new, "{ctx}: unmoved sibling not republished");
            }
        }
    }
}

/// COV-3b: concurrent rank-only moves through a real service conflict.
/// (1) The same item moved to different positions on two replicas converges
/// to one order on both: the rank is one stamped field, and the newer move
/// wins on both replicas whether it was committed first or second. (2) Two different items moved into the same
/// slot on two replicas get the same `rank::between` rank; both replicas then
/// keep the tie and order the tied pair by the tie key (Pins: normalized
/// lineage; Bookmarks: identity).
#[test]
fn cov_concurrent_rank_only_moves_converge_with_documented_tie_rule() {
    for (limit, b_newer) in [(1, true), (1, false), (25, true), (25, false)] {
        two_replicas!(fa, fb, la, lb, ca, cb, a, b, ka, kb, 221);
        let _ = (&fa, &fb);
        let mut server = service(&a);
        let mut ops = Operations::default();
        let created = create(&mut a, &mut ops, 5);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        let items = resolve(&a, &created);
        let ctx = format!("limit={limit} b_newer={b_newer}");
        // (1) A puts item 0 after item 2 ([1,2,0,3,4]); B puts it at the end
        // ([1,2,3,4,0]). A commits first; B's commit conflicts. The newer
        // move wins whichever replica made it (not the later committer).
        let (wall_a, wall_b) = if b_newer {
            (3_000_000, 3_000_100)
        } else {
            (3_000_100, 3_000_000)
        };
        let ha = replica::pull(&mut a, &ka, &server, limit);
        let hb = replica::pull(&mut b, &kb, &server, limit);
        for kind in [BOOKMARK, PIN] {
            let id = list(&items, kind)[0].clone();
            rank_move(&mut a, &mut ops, kind, &items, &id, 3, wall_a + kind);
            rank_move(&mut b, &mut ops, kind, &items, &id, 5, wall_b + kind);
        }
        publish_with_conflict(
            &mut a,
            &ha,
            &ka,
            &mut b,
            &hb,
            &kb,
            &mut server,
            &mut ops,
            limit,
            true,
            &format!("{ctx} same item"),
        );
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        let o = if b_newer {
            [1, 2, 3, 4, 0]
        } else {
            [1, 2, 0, 3, 4]
        };
        for kind in [BOOKMARK, PIN] {
            assert_order(
                &[&a, &b],
                kind,
                &items,
                &permute(list(&items, kind), &o),
                &format!("{ctx} same item"),
            );
        }
        // (2) Same slot, between positions 0 and 1 of the order `o`: A moves
        // `o[3]` there, B moves `o[4]` there. Each resulting order has a
        // unique longest kept set, so each move assigns only the moved item,
        // both `between(rank o[0], rank o[1])`.
        let ha = replica::pull(&mut a, &ka, &server, limit);
        let hb = replica::pull(&mut b, &kb, &server, limit);
        for kind in [BOOKMARK, PIN] {
            let l = list(&items, kind);
            let (x, y) = (l[o[3]].clone(), l[o[4]].clone());
            rank_move(&mut a, &mut ops, kind, &items, &x, 1, 4_000_000 + kind);
            rank_move(&mut b, &mut ops, kind, &items, &y, 1, 4_000_100 + kind);
            assert_eq!(
                rank(&a, kind, &x).0,
                rank(&b, kind, &y).0,
                "{ctx}: kind {kind} same-slot moves produce a rank tie"
            );
        }
        publish_with_conflict(
            &mut a,
            &ha,
            &ka,
            &mut b,
            &hb,
            &kb,
            &mut server,
            &mut ops,
            limit,
            false,
            &format!("{ctx} same slot"),
        );
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        for kind in [BOOKMARK, PIN] {
            let l = list(&items, kind);
            let (x, y) = (l[o[3]].clone(), l[o[4]].clone());
            for (i, s) in [&a, &b].iter().enumerate() {
                assert_eq!(
                    rank(s, kind, &x).0,
                    rank(s, kind, &y).0,
                    "{ctx}: replica {i} kind {kind} keeps the tie"
                );
            }
            let tied =
                if source_order(&tie_key(&a, kind, &x), &tie_key(&a, kind, &y)) == Order::Less {
                    [o[3], o[4]]
                } else {
                    [o[4], o[3]]
                };
            // assert_order also checks the (rank, tie key) order per replica.
            assert_order(
                &[&a, &b],
                kind,
                &items,
                &permute(l, &[o[0], tied[0], tied[1], o[1], o[2]]),
                &format!("{ctx} same slot"),
            );
        }
    }
}

/// COV-3c (sync-design.md "Per-kind deletion policy": "rank alone does not
/// resurrect"; "Pull and page transaction": "a rank-only change does not"
/// yield the death): A deletes items 1 and 2 of each kind and publishes first.
/// B, concurrently and with newer stamps, moves item 1 (rank-only) and edits
/// item 2's title (content). B's commit conflicts and B pulls the tombstones:
/// the rank-only item stays dead on both replicas with the tombstone's
/// association; the content edit yields the death and republishes (the
/// existing edit-beats-delete predicate), so item 2 survives with B's title.
#[test]
fn cov_rank_only_move_does_not_resurrect_against_concurrent_delete() {
    for limit in [1, 25] {
        two_replicas!(fa, fb, la, lb, ca, cb, a, b, ka, kb, 231);
        let _ = (&fa, &fb);
        let mut server = service(&a);
        let mut ops = Operations::default();
        let created = create(&mut a, &mut ops, 4);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        let items = resolve(&a, &created);
        let ctx = format!("limit={limit}");
        let ha = replica::pull(&mut a, &ka, &server, limit);
        let hb = replica::pull(&mut b, &kb, &server, limit);
        for n in [1, 2] {
            let id = local(&a, BOOKMARK, &items.bookmarks[n]);
            let outcome = command(
                &mut a,
                &mut ops,
                Command::DeleteBookmarks(DeleteRequest {
                    selection: Selection::new(vec![id]).unwrap(),
                    owner: owner(),
                }),
                3_000_000 + n as i64,
            );
            changed(outcome, "bookmark delete");
            let id = local(&a, PIN, &items.pins[n]);
            let outcome = command(
                &mut a,
                &mut ops,
                Command::DeletePin(pins::Delete {
                    only_this_pane: false,
                    id,
                    owner: pins::Owner::App,
                    scope_generation: gen0(),
                }),
                3_000_010 + n as i64,
            );
            changed(outcome, "pin delete");
        }
        for kind in [BOOKMARK, PIN] {
            let id = list(&items, kind)[1].clone();
            rank_move(&mut b, &mut ops, kind, &items, &id, 4, 3_000_100 + kind);
        }
        let id = local(&b, BOOKMARK, &items.bookmarks[2]);
        changed(
            command(
                &mut b,
                &mut ops,
                Command::RenameBookmark(RenameBookmark {
                    id,
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    space: SpaceRef::Default,
                    title: "edited after delete".into(),
                    empty_title: EmptyTitle::UseUrl,
                }),
                3_000_200,
            ),
            "bookmark rename",
        );
        let id = local(&b, PIN, &items.pins[2]);
        changed(
            command(
                &mut b,
                &mut ops,
                Command::EditPin(pins::Edit {
                    id,
                    owner: pins::Owner::App,
                    scope_generation: gen0(),
                    title: Some("edited after delete".into()),
                    url: None,
                }),
                3_000_210,
            ),
            "pin edit",
        );
        publish_with_conflict(
            &mut a,
            &ha,
            &ka,
            &mut b,
            &hb,
            &kb,
            &mut server,
            &mut ops,
            limit,
            true,
            &ctx,
        );
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        for kind in [BOOKMARK, PIN] {
            let l = list(&items, kind);
            for (r, s) in [&a, &b].iter().enumerate() {
                assert_eq!(
                    claim(s, kind, &l[1]),
                    None,
                    "{ctx}: replica {r} kind {kind} rank-only item not resurrected"
                );
                let (sid, version, payload): (Option<String>, i64, Option<Vec<u8>>) = s
                    .db
                    .query_row(
                        "SELECT server_id,server_version,server_payload FROM entity_cursors WHERE kind=? AND identity=?",
                        rusqlite::params![kind, &l[1]],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .unwrap();
                let row = server
                    .rows
                    .values()
                    .find(|row| Some(&row.id) == sid.as_ref())
                    .unwrap();
                assert!(
                    row.deleted,
                    "{ctx}: kind {kind} service keeps the tombstone"
                );
                assert_eq!(version, row.version as i64, "{ctx}: tombstone version");
                assert!(
                    payload.is_none_or(|p| p.is_empty()),
                    "{ctx}: no live payload"
                );
                let (e, _) = entity(s, kind, &l[2]);
                assert_eq!(
                    title(&e),
                    "edited after delete",
                    "{ctx}: replica {r} kind {kind} content edit yields the death"
                );
            }
            // The physical groups hold exactly the survivors (no row for the
            // rank-only item, claimed or not).
            assert_order(&[&a, &b], kind, &items, &permute(l, &[0, 2, 3]), &ctx);
            assert!(
                !service_version(&server, &a, kind, &l[2]).1,
                "{ctx}: kind {kind} edit republished live"
            );
        }
    }
}

fn edit_command(store: &Store<'_, '_>, kind: i64, target: &[u8], text: &str) -> Command {
    let id = local(store, kind, target);
    if kind == BOOKMARK {
        Command::RenameBookmark(RenameBookmark {
            id,
            profile: LocalProfileId::new("Default".into()).unwrap(),
            space: SpaceRef::Default,
            title: text.into(),
            empty_title: EmptyTitle::UseUrl,
        })
    } else {
        Command::EditPin(pins::Edit {
            id,
            owner: pins::Owner::App,
            scope_generation: gen0(),
            title: Some(text.into()),
            url: None,
        })
    }
}
const REUSED: [u8; 16] = [0xc4; 16];
const REUSED_WALL: i64 = 3_000_100;
/// The A3 check on replica B: three conflicting bodies under the reused
/// operation ID (another title, another command, a revision guard) are refused
/// with `OperationIdConflict`, and the exact original request returns the
/// original outcome; the data file is unchanged by all four.
fn assert_reuse(
    b: &mut Store<'_, '_>,
    fb: &Fixture,
    kind: i64,
    target: &[u8],
    original: &Outcome,
    ctx: &str,
) {
    let x = OperationId::from_bytes(REUSED);
    let before = fb.scan();
    let other_command = Command::MoveBookmarks(MoveRequest {
        selection: Selection::new(vec![local(b, kind, target)]).unwrap(),
        source: owner(),
        destination: Destination {
            owner: owner(),
            parent: Parent::UseRoot,
        },
        index: Some(0),
    });
    for (revision, conflicting) in [
        (None, edit_command(b, kind, target, "conflicting title")),
        (None, other_command),
        (
            Some(original.revision()),
            edit_command(b, kind, target, "B title"),
        ),
    ] {
        let got = command_with(b, x, revision, conflicting, REUSED_WALL);
        assert!(
            matches!(got, Err(Error::OperationIdConflict)),
            "{ctx}: {got:?}"
        );
        assert!(fb.scan() == before, "{ctx}: refusal wrote");
    }
    let body = edit_command(b, kind, target, "B title");
    let got = command_with(b, x, None, body, REUSED_WALL).unwrap();
    assert_eq!(&got, original, "{ctx}: exact retry");
    assert!(fb.scan() == before, "{ctx}: exact retry wrote");
}

/// COV-4 (design-review.md A3 "same operation ID retried, including
/// conflicting body"; m4-acceptance-review.md G4 "Same operation ID with a
/// conflicting body returns OperationIdConflict without writing; exact retry
/// after reopen returns the same result") at replica level, for a Bookmark
/// rename and a Pin edit on replica B:
/// 1. operation X commits; the same X with a conflicting body is refused
///    without writing and exact X returns the original outcome;
/// 2. A commits an older edit of the same entity first, so B's commit gets the
///    service conflict (code 2, `PullRequired`); B drains the pull, retries
///    and is accepted exactly once (service replies 1, 2, 1 for the entity);
///    the strict settle converges on B's newer value;
/// 3. after the conflict cycle, after settle and after reopen the conflicting
///    bodies are still refused and the exact retry still returns the original
///    outcome, without writing or publishing anything.
#[test]
fn cov_replica_operation_reuse_with_conflicting_body_survives_conflict_cycle() {
    for limit in [1, 25] {
        for kind in [BOOKMARK, PIN] {
            two_replicas!(fa, fb, la, lb, ca, cb, a, b, ka, kb, 241);
            let _ = &fa;
            let mut server = service(&a);
            let mut ops = Operations::default();
            let created = create(&mut a, &mut ops, 2);
            replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
            let items = resolve(&a, &created);
            let ctx = format!("limit={limit} kind={kind}");
            let target = list(&items, kind)[0].clone();
            let body = edit_command(&b, kind, &target, "B title");
            let original = command_with(
                &mut b,
                OperationId::from_bytes(REUSED),
                None,
                body,
                REUSED_WALL,
            )
            .unwrap();
            assert!(
                matches!(original, Outcome::Changed(_)),
                "{ctx}: {original:?}"
            );
            assert_reuse(
                &mut b,
                &fb,
                kind,
                &target,
                &original,
                &format!("{ctx} before publication"),
            );
            let ha = replica::pull(&mut a, &ka, &server, limit);
            let hb = replica::pull(&mut b, &kb, &server, limit);
            let body = edit_command(&a, kind, &target, "A title");
            changed(command(&mut a, &mut ops, body, 3_000_000), "A edit");
            let entity_id = server_id(&a, kind, &target);
            let deliveries = server.deliveries.len();
            publish_with_conflict(
                &mut a,
                &ha,
                &ka,
                &mut b,
                &hb,
                &kb,
                &mut server,
                &mut ops,
                limit,
                true,
                &ctx,
            );
            let replies: Vec<u64> = server.deliveries[deliveries..]
                .iter()
                .flat_map(|d| d.replies.iter())
                .filter(|r| r.id == entity_id)
                .map(|r| r.code)
                .collect();
            assert_eq!(
                replies,
                [1, 2, 1],
                "{ctx}: A accepted, B conflicted, B's retry accepted once"
            );
            assert_reuse(
                &mut b,
                &fb,
                kind,
                &target,
                &original,
                &format!("{ctx} after the conflict cycle"),
            );
            replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
            for (r, s) in [&a, &b].iter().enumerate() {
                assert_eq!(
                    title(&entity(s, kind, &target).0),
                    "B title",
                    "{ctx}: replica {r} converges on B's newer edit"
                );
            }
            let settled = server.deliveries.len();
            assert_reuse(
                &mut b,
                &fb,
                kind,
                &target,
                &original,
                &format!("{ctx} after settle"),
            );
            drop(b);
            let mut b = Store::open(&mut cb, &fb.path).unwrap();
            assert_reuse(
                &mut b,
                &fb,
                kind,
                &target,
                &original,
                &format!("{ctx} after reopen"),
            );
            replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
            assert_eq!(
                server.deliveries.len(),
                settled,
                "{ctx}: the retries published nothing"
            );
        }
    }
}
