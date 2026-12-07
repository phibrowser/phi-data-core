//! M4 acceptance COV-5 (re-acceptance condition 8, docs/testing.md "Conflict
//! response plus drained pull under P4"): a service conflict and the drained
//! pull it requires, on a replica whose own Pin scope choice is pending.
//!
//! Owner rule (2026-10-30, docs/local-transactions.md "Pin input during a
//! pending scope choice"; docs/sync-design.md stable-scope Pin landing
//! policy): while a local scope choice is pending the device rejects local Pin
//! commands and holds every incoming Pin arrival and death raw; other kinds in
//! the same page land normally. The hold ends only through the device's own
//! Apply or Cancel, after which held input lands and all replicas converge.
use super::replica_harness::{self as replica, Operations, Service};
use super::*;
use crate::data::pin_scope::follower::{Progress, Trigger};
use crate::data::sync::publish::{self, Preparation};
use phi_core::{
    bookmarks::{
        creation::{CreateBookmark, UrlInput},
        movement::{Destination, Owner, Parent},
    },
    commands::{EmptyTitle, RenameBookmark, SpaceRef},
    ids::LocalProfileId,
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
fn generation(store: &Store<'_, '_>) -> phi_core::ids::Generation {
    store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .generation
}
fn pending(store: &Store<'_, '_>) -> bool {
    store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .pending
        .is_some()
}
fn claim(store: &Store<'_, '_>, kind: i64, identity: &[u8]) -> Option<String> {
    store
        .db
        .query_row(
            "SELECT local_claim FROM entity_cursors WHERE kind=? AND identity=?",
            rusqlite::params![kind, identity],
            |r| r.get(0),
        )
        .unwrap()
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
/// Every Pin row, Pin asset and Pin cursor: the physical Pin state that held
/// input and refused commands must leave untouched.
fn pin_physical(db: &Connection) -> Vec<Vec<rusqlite::types::Value>> {
    let mut all = Vec::new();
    for sql in [
        "SELECT * FROM tab_rows WHERE row_kind=3 ORDER BY local_id",
        "SELECT * FROM tab_assets WHERE tab_id IN (SELECT local_id FROM tab_rows WHERE row_kind=3) ORDER BY tab_id,pane",
        "SELECT * FROM entity_cursors WHERE kind=4 ORDER BY identity",
    ] {
        let mut q = db.prepare(sql).unwrap();
        let n = q.column_count();
        all.extend(
            q.query_map([], |r| (0..n).map(|i| r.get(i)).collect())
                .unwrap()
                .collect::<Result<Vec<Vec<_>>, _>>()
                .unwrap(),
        );
    }
    all
}
fn bookmark_title(store: &Store<'_, '_>, local: &str) -> String {
    store
        .db
        .query_row(
            "SELECT title FROM tab_rows WHERE local_id=?",
            [local],
            |r| r.get(0),
        )
        .unwrap()
}
fn rename(store: &mut Store<'_, '_>, ops: &mut Operations, local: &str, title: &str, wall: i64) {
    let outcome = command(
        store,
        ops,
        Command::RenameBookmark(RenameBookmark {
            id: LocalTabId::new(local.into()).unwrap(),
            profile: LocalProfileId::new("Default".into()).unwrap(),
            space: SpaceRef::Default,
            title: title.into(),
            empty_title: EmptyTitle::UseUrl,
        }),
        wall,
    );
    assert!(
        matches!(outcome, Outcome::Changed(_)),
        "rename: {outcome:?}"
    );
}
fn pin_entries(server: &Service) -> Vec<(String, u64, bool)> {
    server
        .rows
        .values()
        .filter(|r| r.kind == commits::Kind::Pin)
        .map(|r| (r.id.clone(), r.version, r.deleted))
        .collect()
}
const HELD_LIVE: &str =
    "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0";

#[derive(Clone, Copy, Debug)]
enum End {
    Apply,
    Cancel,
}

/// What one replica sent while the service answered each commit: entity kinds
/// per request, and which requests drew a conflict (and so a drained pull).
#[derive(Default)]
struct Sent {
    kinds: Vec<Vec<commits::Kind>>,
    conflicted: Vec<Vec<commits::Kind>>,
    accepted: Vec<Vec<commits::Kind>>,
}
/// The harness round's publication loop on an already open round, recording
/// requests and running `after_pull` after each conflict's drained pull.
fn publish_with_conflicts(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
    limit: usize,
    after_pull: &mut dyn FnMut(&mut Store<'_, '_>),
) -> Sent {
    let mut sent = Sent::default();
    for _ in 0..128 {
        let attempt = match store
            .prepare_sync_next(store.token(), h, ops.next(), private)
            .unwrap()
        {
            Preparation::Ready(p) => store.issue_sync_commit(store.token(), p, private).unwrap(),
            Preparation::Blocked(publish::Block::MetadataPending) => continue,
            Preparation::Blocked(publish::Block::Dependency | publish::Block::PinScope)
            | Preparation::NoChange => {
                return sent;
            }
            other => panic!("unexpected preparation: {other:?}"),
        };
        let kinds: Vec<_> = commits::Request::restore(attempt.body())
            .unwrap()
            .entries()
            .iter()
            .map(|e| e.kind)
            .collect();
        sent.kinds.push(kinds.clone());
        let body = server.commit(attempt.device_id(), attempt.body());
        match replica::accept(store, attempt, &body) {
            publish::Progress::Accepted => sent.accepted.push(kinds),
            publish::Progress::PullRequired => {
                sent.conflicted.push(kinds);
                replica::pull_remaining(store, h, private, server, limit);
                after_pull(store);
            }
            other => panic!("unexpected commit result: {other:?}"),
        }
    }
    panic!("publication did not drain")
}

fn run(limit: usize, delete: bool, end: End) {
    let ctx = format!("limit={limit} delete={delete} end={end:?}");
    let fs: Vec<_> = (0..3)
        .map(|i| Fixture::new_replica("account", [231 + i; 16]))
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
    let ka = replica::initialize(&mut a, 241);
    let kb = replica::initialize(&mut b, 242);
    let kc = replica::initialize(&mut c, 243);
    let keys = [&ka, &kb, &kc];
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    let settle = |a: &mut Store<'_, '_>,
                  b: &mut Store<'_, '_>,
                  c: &mut Store<'_, '_>,
                  server: &mut Service,
                  ops: &mut Operations| {
        replica::settle_all(&mut [a, b, c], &keys, &[0, 1, 2], server, ops, limit);
    };

    // Synced baseline on every replica: two App Pins and one Bookmark.
    let gen0 = generation(&a);
    let Outcome::Created { ids, .. } = command(
        &mut a,
        &mut ops,
        Command::CreatePins(pins::Create {
            owner: pins::Owner::App,
            scope_generation: gen0,
            entries: (0..2)
                .map(|n| pins::NewPin {
                    panes: Vec::new(),
                    title: format!("held pin {n}"),
                    url: UrlInput::Serialized(format!("https://cov5.test/pin/{n}")),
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
    let pin_locals: Vec<String> = ids.iter().map(|id| id.as_str().to_string()).collect();
    let Outcome::Created { ids, .. } = command(
        &mut a,
        &mut ops,
        Command::CreateBookmark(CreateBookmark {
            extra_panes: Vec::new(),
            title: Some("bookmark base".into()),
            url: UrlInput::Serialized("https://cov5.test/bookmark".into()),
            destination: Destination {
                owner: Owner {
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    space: SpaceRef::Default,
                },
                parent: Parent::UseRoot,
            },
            index: Some(0),
            empty_title: EmptyTitle::UseUrl,
            secondary: None,
            assets: [None, None],
        }),
        1_000_030,
    ) else {
        panic!("bookmark create")
    };
    let bookmark_local = ids[0].as_str().to_string();
    settle(&mut a, &mut b, &mut c, &mut server, &mut ops);
    let edited = identity(&a, 4, &pin_locals[0]);
    let deleted = identity(&a, 4, &pin_locals[1]);
    let bookmark = identity(&a, 3, &bookmark_local);
    assert_eq!(generation(&a), gen0, "{ctx}");

    // A starts a scope choice. Nobody has received it yet.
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
        panic!("{ctx}: {requested:?}")
    };
    assert!(pending(&a), "{ctx}");
    // A non-Pin command still commits while the choice is pending; it is the
    // outbound change that will meet the conflict.
    rename(
        &mut a,
        &mut ops,
        &bookmark_local,
        "bookmark by A",
        2_000_300,
    );
    // A opens its round before B's commits reach the service.
    let ha = replica::pull(&mut a, &ka, &server, limit);
    let a_pins = pin_physical(&a.db);
    assert_eq!(count(&a.db, HELD_LIVE), 0, "{ctx}");

    // B, which has not seen A's choice, edits one synced Pin, optionally
    // deletes the other, renames the same Bookmark (earlier stamp) and
    // publishes first.
    let be = claim(&b, 4, &edited).unwrap();
    assert!(matches!(
        command(
            &mut b,
            &mut ops,
            Command::EditPin(pins::Edit {
                id: LocalTabId::new(be).unwrap(),
                owner: pins::Owner::App,
                scope_generation: gen0,
                title: Some("edited by B".into()),
                url: None,
            }),
            2_000_100,
        ),
        Outcome::Changed(_)
    ));
    if delete {
        let bd = claim(&b, 4, &deleted).unwrap();
        assert!(matches!(
            command(
                &mut b,
                &mut ops,
                Command::DeletePin(pins::Delete {
                    only_this_pane: false,
                    id: LocalTabId::new(bd).unwrap(),
                    owner: pins::Owner::App,
                    scope_generation: gen0,
                }),
                2_000_101,
            ),
            Outcome::Changed(_)
        ));
    }
    let bb = claim(&b, 3, &bookmark).unwrap();
    rename(&mut b, &mut ops, &bb, "bookmark by B", 2_000_200);
    let delivered = replica::round(&mut b, &kb, &mut server, &mut ops, limit);
    assert!(delivered > 0, "{ctx}: B published nothing");
    let b_pins = pin_entries(&server);

    // A publishes inside its open round. The service answers A's Bookmark
    // change with a conflict (B committed first); A drains the pull, which
    // delivers B's Pin input too.
    let mut checked = 0;
    let sent = publish_with_conflicts(
        &mut a,
        &ha,
        &ka,
        &mut server,
        &mut ops,
        limit,
        &mut |a: &mut Store<'_, '_>| {
            // Every incoming Pin arrival is held raw; Pin rows, assets and
            // cursors are untouched; the choice is still pending.
            assert!(count(&a.db, HELD_LIVE) > 0, "{ctx}: B's Pin input not held");
            assert_eq!(pin_physical(&a.db), a_pins, "{ctx}: held Pin input landed");
            assert_eq!(titles(a), ["held pin 0", "held pin 1"], "{ctx}");
            assert!(pending(a), "{ctx}");
            checked += 1;
        },
    );
    assert!(
        sent.conflicted
            .iter()
            .any(|k| k.contains(&commits::Kind::Bookmark)),
        "{ctx}: no Bookmark conflict: {:?}",
        sent.kinds
    );
    assert!(checked > 0, "{ctx}");
    // The conflicted Bookmark change is retried after the pull and accepted,
    // with A's later rename winning on the service and locally.
    assert!(
        sent.accepted
            .iter()
            .any(|k| k.contains(&commits::Kind::Bookmark)),
        "{ctx}: Bookmark retry not accepted: {:?}",
        sent.kinds
    );
    assert!(
        server
            .entities(commits::Kind::Bookmark)
            .iter()
            .any(|e| matches!(
                &e.kind,
                Some(EntityKind::Bookmark(p)) if value(&p.title).str() == "bookmark by A"
            )),
        "{ctx}: service lacks A's Bookmark rename"
    );
    assert_eq!(
        bookmark_title(&a, &bookmark_local),
        "bookmark by A",
        "{ctx}"
    );
    // No Pin publication from A while the choice is pending.
    assert!(
        sent.kinds.iter().all(|k| !k.contains(&commits::Kind::Pin)),
        "{ctx}: A published Pins while pending: {:?}",
        sent.kinds
    );
    assert_eq!(pin_entries(&server), b_pins, "{ctx}");
    // A further full pull keeps everything held.
    drop(replica::pull(&mut a, &ka, &server, limit));
    assert!(count(&a.db, HELD_LIVE) > 0, "{ctx}");
    assert_eq!(pin_physical(&a.db), a_pins, "{ctx}");
    assert!(pending(&a), "{ctx}");

    // Local Pin commands on A stay refused at the pending generation without
    // touching Pin state; a non-Pin command still commits.
    let pending_gen = generation(&a);
    let ae = claim(&a, 4, &edited).unwrap();
    let refused = [
        Command::EditPin(pins::Edit {
            id: LocalTabId::new(ae.clone()).unwrap(),
            owner: pins::Owner::App,
            scope_generation: pending_gen,
            title: Some("edited by A while pending".into()),
            url: None,
        }),
        Command::CreatePins(pins::Create {
            owner: pins::Owner::App,
            scope_generation: pending_gen,
            entries: vec![pins::NewPin {
                panes: Vec::new(),
                title: "created while pending".into(),
                url: UrlInput::Serialized("https://cov5.test/pending".into()),
                partner: None,
                layout: None,
            }],
            index: Some(0),
        }),
        Command::DeletePin(pins::Delete {
            only_this_pane: false,
            id: LocalTabId::new(ae).unwrap(),
            owner: pins::Owner::App,
            scope_generation: pending_gen,
        }),
    ];
    for (n, request) in refused.into_iter().enumerate() {
        let outcome = command(&mut a, &mut ops, request, 2_000_400 + n as i64);
        assert!(
            matches!(
                outcome,
                Outcome::Rejected {
                    reason: Rejection::StaleScope,
                    ..
                }
            ),
            "{ctx}: pending Pin command {n}: {outcome:?}"
        );
        assert_eq!(pin_physical(&a.db), a_pins, "{ctx}: Pin command {n}");
    }
    rename(
        &mut a,
        &mut ops,
        &bookmark_local,
        "bookmark by A again",
        2_000_500,
    );

    // The choice settles through A's own scope event.
    match end {
        End::Apply => {
            let progress = a
                .follow_pin_scope_at(a.token(), 0, Trigger::Wake, Some(date()))
                .unwrap();
            assert!(
                matches!(progress, Progress::Applied { .. }),
                "{ctx}: {progress:?}"
            );
        }
        End::Cancel => {
            let outcome = a
                .execute_at(
                    a.token(),
                    &Request {
                        store: a.token.store,
                        operation: ops.next(),
                        expected_revision: None,
                        command: Command::CancelPinScope(pins::scope::CancelScope {
                            transition,
                            desired_revision: revision,
                        }),
                    },
                    LocalTimestamp::from_unix_milliseconds(2_000_600),
                )
                .unwrap();
            assert!(matches!(outcome, Outcome::Changed(_)), "{ctx}: {outcome:?}");
        }
    }
    assert!(!pending(&a), "{ctx}");
    settle(&mut a, &mut b, &mut c, &mut server, &mut ops);

    // Held input landed: B's edit (and delete) are on every replica, nothing
    // stays held, and every replica is in the settled scope.
    let (scope, mut expected): (_, Vec<String>) = match end {
        // App source backup plus its Profile copy for each surviving Pin.
        End::Apply => (pins::Scope::Profile, vec!["edited by B".into(); 2]),
        End::Cancel => (pins::Scope::App, vec!["edited by B".into()]),
    };
    if !delete {
        let n = expected.len();
        expected.extend(vec!["held pin 1".to_string(); n]);
    }
    let held = "SELECT count(*) FROM unreadable_arrivals WHERE disposition IN(0,8)";
    for (store, who) in [(&a, "A"), (&b, "B"), (&c, "C")] {
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!(state.actual, scope, "{ctx} {who}");
        assert!(state.pending.is_none(), "{ctx} {who}");
        assert_eq!(titles(store), expected, "{ctx} {who}");
        assert_eq!(count(&store.db, held), 0, "{ctx} {who}: held input remains");
        assert_eq!(
            bookmark_title(store, &claim(store, 3, &bookmark).unwrap()),
            "bookmark by A again",
            "{ctx} {who}"
        );
        if delete {
            assert!(claim(store, 4, &deleted).is_none(), "{ctx} {who}");
        }
    }
    assert!(server.entities(commits::Kind::Pin).iter().any(|e| matches!(
        &e.kind,
        Some(EntityKind::PinTab(p)) if value(&p.title).str() == "edited by B"
    )));

    // Pin commands work again on A once the scope is stable.
    let owner = match end {
        End::Apply => pins::Owner::Profile(LocalProfileId::new("Default".into()).unwrap()),
        End::Cancel => pins::Owner::App,
    };
    let stable_gen = generation(&a);
    let created = command(
        &mut a,
        &mut ops,
        Command::CreatePins(pins::Create {
            owner,
            scope_generation: stable_gen,
            entries: vec![pins::NewPin {
                panes: Vec::new(),
                title: "after settle".into(),
                url: UrlInput::Serialized("https://cov5.test/after".into()),
                partner: None,
                layout: None,
            }],
            index: Some(0),
        }),
        3_000_000,
    );
    assert!(
        matches!(created, Outcome::Created { .. }),
        "{ctx}: {created:?}"
    );
    settle(&mut a, &mut b, &mut c, &mut server, &mut ops);
    expected.insert(0, "after settle".into());
    for (store, who) in [(&a, "A"), (&b, "B"), (&c, "C")] {
        assert_eq!(titles(store), expected, "{ctx} {who}");
    }
}

/// Conflict plus drained pull while A's scope choice is pending, settled by
/// A's follower applying the choice.
#[test]
fn cov_p4_conflict_pull_under_pending_scope_then_apply() {
    for limit in [1, 25] {
        for delete in [false, true] {
            run(limit, delete, End::Apply);
        }
    }
}

/// The same schedule settled by cancelling the pending choice.
#[test]
fn cov_p4_conflict_pull_under_pending_scope_then_cancel() {
    for limit in [1, 25] {
        for delete in [false, true] {
            run(limit, delete, End::Cancel);
        }
    }
}
