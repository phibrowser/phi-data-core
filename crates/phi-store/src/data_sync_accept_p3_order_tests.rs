//! M4 replica-independent ordinal order (2026-11-03, A27). A Space created on
//! replica A gets an uppercase local ID there (sorting before `default-space`)
//! and a hashed `phi-space-…` ID on replica B (sorting after it), so the
//! legacy order (local IDs, then the initiator's preferred collection) gave
//! the two replicas different ordinal-zero variants. The owner-identity order
//! (kind-31 v22, kind-35 source v6) ranks source owners by their account
//! identity from the recorded bindings, so both replicas agree: the follower
//! merges automatically, without a repair case, and both settle at the strict
//! fixed point with one published identity per Pin.
use super::replica_harness::{self as replica, Operations, Service};
use super::*;
use crate::data::pin_scope::follower::{Progress, Trigger};
use phi_core::{
    pins::{
        self, Scope,
        scope::{ApplyScope, ChangeScope},
    },
    wire::{EntityKind, PinOwner, commits, value},
};
use std::collections::BTreeMap;

const V22: &[u8] = b"phi-pin-scope-conversion-v22\0";

fn command(store: &mut Store<'_, '_>, ops: &mut Operations, command: Command) -> Outcome {
    let request = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command,
    };
    store.execute_at(store.token(), &request, date()).unwrap()
}
fn generation(store: &Store<'_, '_>) -> phi_core::ids::Generation {
    store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .generation
}
fn default_profile() -> LocalProfileId {
    LocalProfileId::new("Default".into()).unwrap()
}
/// Live Pin rows (local ID, owner ID, lineage, title) of one owner kind.
fn rows(store: &Store<'_, '_>, kind: i64) -> Vec<(String, String, String, String)> {
    store
        .db
        .prepare("SELECT local_id,coalesce(pin_owner_id,''),pin_lineage,title FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=? AND pin_dormant=0 ORDER BY local_id")
        .unwrap()
        .query_map([kind], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                String::from_utf8(r.get::<_, Vec<u8>>(2)?).unwrap(),
                r.get(3)?,
            ))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
/// Target-owner Pins by lineage: the replica-comparable conversion result.
fn by_lineage(store: &Store<'_, '_>, kind: i64) -> BTreeMap<String, String> {
    rows(store, kind).into_iter().map(|r| (r.2, r.3)).collect()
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
/// Kind-31 records (format, evidence) in revision order.
fn proofs(store: &Store<'_, '_>) -> Vec<(i64, Vec<u8>)> {
    store
        .db
        .prepare("SELECT format_version,evidence FROM lifecycle_journals WHERE kind=31 ORDER BY expected_revision")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}
/// Local ID of the one non-default Space.
fn work_local(store: &Store<'_, '_>) -> String {
    store
        .db
        .query_row(
            "SELECT local_id FROM spaces WHERE local_id<>'default-space'",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
/// The documented A27 rank of a Space source owner on this replica: class 0
/// with (wire Profile UUID, NUL, wire Space UUID) when bound, else class 1
/// with its canonical local key.
fn space_rank(store: &Store<'_, '_>, local: &str) -> (u8, Vec<u8>) {
    let owner = pins::Owner::Space {
        profile: default_profile(),
        space: SpaceRef::Space(LocalSpaceId::new(local.into()).unwrap()),
    };
    let profile =
        crate::data::pins::wire_owner(&store.db, &pins::Owner::Profile(default_profile())).unwrap();
    match (
        crate::data::pins::wire_owner(&store.db, &owner).unwrap(),
        profile,
    ) {
        (Some(PinOwner::Space(space)), Some(PinOwner::Profile(profile))) => {
            let mut key = profile.into_bytes();
            key.push(0);
            key.extend(space.as_bytes());
            (0, key)
        }
        _ => {
            let (kind, key) = owner.canonical_key();
            let mut out = vec![kind];
            out.extend(key.as_bytes());
            (1, out)
        }
    }
}
fn choose(
    store: &mut Store<'_, '_>,
    ops: &mut Operations,
    target: Scope,
    preferred_space: Option<String>,
) -> Request {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let choice = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command: Command::ChangePinScope(ChangeScope {
            source: state.actual,
            target,
            generation: state.generation,
            preferred_profile: None,
            preferred_space: preferred_space.map(|s| LocalSpaceId::new(s).unwrap()),
        }),
    };
    let requested = store.execute_at(store.token(), &choice, date()).unwrap();
    assert!(
        matches!(requested, Outcome::PinScopeRequested { .. }),
        "{requested:?}"
    );
    Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command: Command::ApplyPinScope(ApplyScope {
            transition: choice.operation,
            desired_revision: requested.revision(),
        }),
    }
}
/// Live published Pins of the target owner kind, (lineage, title).
fn published(server: &Service, target: Scope) -> Vec<(String, String)> {
    let mut all: Vec<_> = server
        .entities(commits::Kind::Pin)
        .into_iter()
        .filter_map(|e| match e.kind {
            Some(EntityKind::PinTab(pin))
                if match target {
                    Scope::App => matches!(pin.owner, PinOwner::App),
                    _ => matches!(pin.owner, PinOwner::Profile(_)),
                } =>
            {
                Some((pin.pin_uuid.clone(), value(&pin.title).str().to_owned()))
            }
            _ => None,
        })
        .collect();
    all.sort();
    all
}

/// Two replicas, one shared Pin "shared" created in `start` scope (App, or
/// the Default Profile) and converted to Space scope, its Work copy edited to
/// "work edit" on the first replica. The Work Space is created on replica A
/// and materialized on B. Returns the shared lineage. A Space-to-App witness
/// starts from a Profile Pin: an App round trip keeps an established App
/// target, which is the retained-target repair path, not this witness.
#[allow(clippy::too_many_arguments)]
fn prepare<'x, 'y>(
    a: &mut Store<'x, 'y>,
    b: &mut Store<'x, 'y>,
    ka: &DevicePrivateKey,
    kb: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
    first_is_a: bool,
    start: Scope,
) -> String {
    replica::settle(a, ka, b, kb, server, ops, 25);
    let Outcome::SpaceCreated { .. } = command(
        a,
        ops,
        Command::CreateSpace(phi_core::commands::CreateSpace {
            profile: default_profile(),
            name: "Work".into(),
            color_hex: "#456".into(),
            icon_name: "work".into(),
            root_title: "Bookmarks".into(),
            after: None,
        }),
    ) else {
        panic!("space")
    };
    replica::settle(a, ka, b, kb, server, ops, 25);
    // The legacy local order differs between the replicas.
    assert!(
        work_local(a).as_str() < "default-space",
        "{}",
        work_local(a)
    );
    assert!(
        work_local(b).as_str() > "default-space",
        "{}",
        work_local(b)
    );
    let (first, kf, second, ks) = if first_is_a {
        (&mut *a, ka, &mut *b, kb)
    } else {
        (&mut *b, kb, &mut *a, ka)
    };
    if start == Scope::Profile {
        let apply = choose(first, ops, Scope::Profile, None);
        assert!(matches!(
            first.execute_at(first.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        replica::settle(first, kf, second, ks, server, ops, 25);
    }
    let Outcome::Created { .. } = command(
        first,
        ops,
        Command::CreatePins(pins::Create {
            owner: if start == Scope::Profile {
                pins::Owner::Profile(default_profile())
            } else {
                pins::Owner::App
            },
            scope_generation: generation(first),
            entries: vec![pins::NewPin {
                panes: Vec::new(),
                title: "shared".into(),
                url: phi_core::bookmarks::creation::UrlInput::Serialized(
                    "https://p3.test/shared".into(),
                ),
                partner: None,
                layout: None,
            }],
            index: Some(0),
        }),
    ) else {
        panic!("pin")
    };
    replica::settle(first, kf, second, ks, server, ops, 25);
    let apply = choose(first, ops, Scope::Space, None);
    assert!(matches!(
        first.execute_at(first.token(), &apply, date()).unwrap(),
        Outcome::Changed(_)
    ));
    replica::settle(first, kf, second, ks, server, ops, 25);
    let work = work_local(first);
    let copy = rows(first, 2)
        .into_iter()
        .find(|r| r.1 == work)
        .expect("Work copy");
    let outcome = command(
        first,
        ops,
        Command::EditPin(pins::Edit {
            id: LocalTabId::new(copy.0.clone()).unwrap(),
            owner: pins::Owner::Space {
                profile: default_profile(),
                space: SpaceRef::Space(LocalSpaceId::new(work).unwrap()),
            },
            scope_generation: generation(first),
            title: Some("work edit".into()),
            url: None,
        }),
    );
    assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
    replica::settle(first, kf, second, ks, server, ops, 25);
    for store in [&*first, &*second] {
        let titles: Vec<_> = rows(store, 2).into_iter().map(|r| (r.2, r.3)).collect();
        assert_eq!(titles.len(), 2);
        assert!(
            titles.iter().all(|t| t.0 == copy.2),
            "one lineage, two Spaces"
        );
    }
    copy.2
}

/// The ordinal-zero winner by the A27 rule, evaluated independently on each
/// replica: the copy whose Space has the smaller rank. The two replicas must
/// name the same title.
fn expected_zero(store: &Store<'_, '_>) -> &'static str {
    let work = space_rank(store, &work_local(store));
    let default = space_rank(store, "default-space");
    if work < default {
        "work edit"
    } else {
        "shared"
    }
}

fn fixtures() -> (Fixture, Fixture) {
    let fa = Fixture::new_replica("account", [97; 16]);
    let fb = Fixture::new_replica("account", [98; 16]);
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
    (fa, fb)
}

fn sequential(first_is_a: bool, target: Scope, preferred_work: bool) {
    let ctx = format!("first_is_a={first_is_a} target={target:?} preferred_work={preferred_work}");
    let kind = if target == Scope::App { 0 } else { 1 };
    let (fa, fb) = fixtures();
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let ka = replica::initialize(&mut a, 151);
    let kb = replica::initialize(&mut b, 152);
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    let start = if target == Scope::App {
        Scope::Profile
    } else {
        Scope::App
    };
    let lineage = prepare(
        &mut a,
        &mut b,
        &ka,
        &kb,
        &mut server,
        &mut ops,
        first_is_a,
        start,
    );
    // Both replicas evaluate the rule to the same winner although their
    // local Space IDs order the other way round on one of them.
    let winner = expected_zero(&a);
    assert_eq!(winner, expected_zero(&b), "{ctx}");
    let (first, kf, second, ks) = if first_is_a {
        (&mut a, &ka, &mut b, &kb)
    } else {
        (&mut b, &kb, &mut a, &ka)
    };
    // The initiator may prefer Work; the preference orders display only.
    let preferred = preferred_work.then(|| work_local(first));
    let apply = choose(first, &mut ops, target, preferred);
    let done = first.execute_at(first.token(), &apply, date()).unwrap();
    assert!(matches!(done, Outcome::Changed(_)), "{ctx}: {done:?}");
    let converted = by_lineage(first, kind);
    assert_eq!(converted.len(), 2, "{ctx}: {converted:?}");
    assert_eq!(converted[&lineage], winner, "{ctx}: ordinal zero");
    let proof = proofs(first).pop().unwrap();
    assert_eq!(proof.0, 22, "{ctx}: v22 without other wrappers");
    assert!(proof.1.starts_with(V22), "{ctx}");
    for _ in 0..3 {
        replica::round(first, kf, &mut server, &mut ops, 25);
    }
    assert_eq!(published(&server, target).len(), 2, "{ctx}");
    drop(replica::pull(second, ks, &server, 25));
    let progress = second
        .follow_pin_scope_at(second.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(
        matches!(progress, Progress::Applied { .. }),
        "{ctx}: automatic merge, no prompt: {progress:?}"
    );
    // The follower names its automatic matches around the v22 body.
    let (format, evidence) = proofs(second).pop().unwrap();
    assert!(matches!(format, 20 | 21), "{ctx}: {format}");
    assert!(contains(&evidence, V22), "{ctx}");
    assert_eq!(
        by_lineage(second, kind),
        converted,
        "{ctx}: equal ordinals and content"
    );
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    let live = published(&server, target);
    let lineages: std::collections::BTreeSet<_> = live.iter().map(|(l, _)| l).collect();
    assert_eq!(live.len(), 2, "{ctx}: {live:?}");
    assert_eq!(lineages.len(), 2, "{ctx}: one published identity per Pin");
    for store in [&a, &b] {
        assert_eq!(repairs(store), (0, 0), "{ctx}: no repair");
        assert_eq!(by_lineage(store, kind), converted, "{ctx}");
    }
    let expected: BTreeMap<_, _> = live.into_iter().collect();
    assert_eq!(expected, converted, "{ctx}: published equals local");
    // Both replicas mount their records and recompute the same order.
    drop(a);
    drop(b);
    let a = Store::open(&mut ca, &fa.path).unwrap();
    let b = Store::open(&mut cb, &fb.path).unwrap();
    assert_eq!(by_lineage(&a, kind), by_lineage(&b, kind), "{ctx}");
}

#[test]
fn accept_p3_space_created_on_a_converts_to_profile_in_both_device_orders() {
    for first_is_a in [true, false] {
        sequential(first_is_a, Scope::Profile, false);
    }
}

#[test]
fn accept_p3_space_created_on_a_converts_to_app_in_both_device_orders() {
    for first_is_a in [true, false] {
        sequential(first_is_a, Scope::App, false);
    }
}

#[test]
fn accept_p3_initiator_preferred_work_space_does_not_change_ordinals() {
    for first_is_a in [true, false] {
        sequential(first_is_a, Scope::Profile, true);
    }
}

/// Kind-32 page-match formats of one replica, sorted.
fn page_matches(store: &Store<'_, '_>) -> Vec<i64> {
    let mut all: Vec<i64> = store
        .db
        .prepare("SELECT format_version FROM lifecycle_journals WHERE kind=32")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    all.sort();
    all
}

/// P3 mode 3: the Space is created on A, `first_is_a` names the replica that
/// creates and edits the shared Pin, and both replicas convert from Space to
/// `target` before exchanging. Each assigns the same ordinals and content on
/// its own (A27). With `strict`, they then settle in the order that starts
/// with the first replica. D3 (kind-32 v3): whichever replica meets the
/// other's converted Pins at its stable-scope page owner admits the
/// ordinal-zero arrival by rule (b) (two candidates of the base: the
/// ordinal-zero row and the ordinal-one continuation; equal final signature;
/// disclosed lineage through the retained Space backups) and the ordinal-one
/// arrival by the v1 continuation rule. No input stays held, no repair is
/// created, and the strict fixed point holds.
fn concurrent(first_is_a: bool, target: Scope, strict: bool) {
    let ctx = format!("first_is_a={first_is_a} target={target:?}");
    let kind = if target == Scope::App { 0 } else { 1 };
    let start = if target == Scope::App {
        Scope::Profile
    } else {
        Scope::App
    };
    let (fa, fb) = fixtures();
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let ka = replica::initialize(&mut a, 151);
    let kb = replica::initialize(&mut b, 152);
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    let lineage = prepare(
        &mut a,
        &mut b,
        &ka,
        &kb,
        &mut server,
        &mut ops,
        first_is_a,
        start,
    );
    let winner = expected_zero(&a);
    assert_eq!(winner, expected_zero(&b), "{ctx}");
    // Rule-(a) page matches (v2) of the earlier App/Profile -> Space step.
    let earlier = [page_matches(&a), page_matches(&b)];
    for store in [&mut a, &mut b] {
        let apply = choose(store, &mut ops, target, None);
        let done = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(done, Outcome::Changed(_)), "{ctx}: {done:?}");
        assert_eq!(proofs(store).pop().unwrap().0, 22, "{ctx}");
    }
    let converted = by_lineage(&a, kind);
    assert_eq!(converted.len(), 2, "{ctx}");
    assert_eq!(converted[&lineage], winner, "{ctx}: ordinal zero");
    assert_eq!(
        by_lineage(&b, kind),
        converted,
        "{ctx}: equal ordinals and content"
    );
    if strict {
        let order = if first_is_a { [0, 1] } else { [1, 0] };
        replica::settle_all(
            &mut [&mut a, &mut b],
            &[&ka, &kb],
            &order,
            &mut server,
            &mut ops,
            25,
        );
        for store in [&a, &b] {
            assert_eq!(repairs(store), (0, 0), "{ctx}");
            assert_eq!(by_lineage(store, kind), converted, "{ctx}");
        }
        assert_eq!(published(&server, target).len(), 2, "{ctx}");
        // New kind-32 records of this step: the replica that first pulls the
        // other's converted Pins writes v1 (ordinal one) and v3 (ordinal
        // zero, rule (b)); the other replica writes none.
        let added: Vec<Vec<i64>> = [page_matches(&a), page_matches(&b)]
            .into_iter()
            .zip(&earlier)
            .map(|(now, before)| {
                let mut now = now;
                for f in before {
                    let at = now.iter().position(|n| n == f).unwrap();
                    now.remove(at);
                }
                now
            })
            .collect();
        assert!(
            added == [vec![], vec![1, 3]] || added == [vec![1, 3], vec![]],
            "{ctx}: {added:?}"
        );
        drop((a, b));
        let a = Store::open(&mut ca, &fa.path).unwrap();
        let b = Store::open(&mut cb, &fb.path).unwrap();
        assert_eq!(by_lineage(&a, kind), converted, "{ctx}: mounts");
        assert_eq!(by_lineage(&b, kind), converted, "{ctx}: mounts");
    }
}

#[test]
fn accept_p3_concurrent_conversions_assign_equal_ordinals_and_content() {
    concurrent(true, Scope::Profile, false);
}

/// Space to Profile, both device orders (D3, kind-32 v3).
#[test]
fn accept_p3_concurrent_conversions_settle_strictly() {
    for first_is_a in [true, false] {
        concurrent(first_is_a, Scope::Profile, true);
    }
}

/// Space to App, both device orders (D3, kind-32 v3).
#[test]
fn accept_d3_space_source_concurrent_conversions_to_app_settle_strictly() {
    for first_is_a in [true, false] {
        concurrent(first_is_a, Scope::App, true);
    }
}

// Explicit no-input repair path (kind-35 source v7, kind-31 v22 around v10).

fn create_space(store: &mut Store<'_, '_>, ops: &mut Operations, name: &str) {
    let Outcome::SpaceCreated { .. } = command(
        store,
        ops,
        Command::CreateSpace(phi_core::commands::CreateSpace {
            profile: default_profile(),
            name: name.into(),
            color_hex: "#456".into(),
            icon_name: "work".into(),
            root_title: "Bookmarks".into(),
            after: None,
        }),
    ) else {
        panic!("space {name}")
    };
}
fn apply_request(store: &mut Store<'_, '_>, ops: &mut Operations, target: Scope) -> Request {
    choose(store, ops, target, None)
}
fn decide_all(
    store: &Store<'_, '_>,
    ops: &mut Operations,
    record: &pin_scope::RepairInspection,
    keep: bool,
) -> Request {
    use phi_core::pins::scope::repair::{Action, Choice, Decision};
    Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command: Command::RecordPinRepairDecision(Decision {
            case: record.case,
            evidence_digest: record.digest,
            generation: record.pending.intent.generation,
            sources: record.sources.clone(),
            choices: record
                .contributions
                .iter()
                .map(|contribution| Choice {
                    contribution: contribution.clone(),
                    action: if keep {
                        Action::KeepNew { partner: None }
                    } else {
                        Action::Archive
                    },
                })
                .collect(),
        }),
    }
}
/// Latest kind-35 row: (format, evidence).
fn case_row(store: &Store<'_, '_>) -> (i64, Vec<u8>) {
    store
        .db
        .query_row(
            "SELECT format_version,evidence FROM lifecycle_journals WHERE kind=35 ORDER BY expected_revision DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}

/// Two App Pins copied into three Spaces of the Default Profile (Default,
/// plus Work and Home created on A). The converting replica edits the Work
/// copy of "shared" (a second signature in one lineage) and gives the Home
/// copy of "other" a local-only difference, so its Space to Profile
/// conversion needs a no-input (non-coupled) case for "other". Since slice 4b
/// (kind-31 v23) an override title is device data that a widening merges, so
/// the difference is a cell the merge still compares (the bookmark-only
/// secondary title; it was the override title before). The
/// user decides that case; both "shared" variants keep their native
/// allocations, in the case's recorded order, and the follower must
/// reproduce exactly those identities.
fn explicit(first_is_a: bool, legacy: bool, keep: bool) {
    let ctx = format!("first_is_a={first_is_a} legacy={legacy} keep={keep}");
    if legacy {
        crate::data::tests::LEGACY_ORDINAL_ORDER.with(|o| o.set(true));
    }
    let (fa, fb) = fixtures();
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let ka = replica::initialize(&mut a, 151);
    let kb = replica::initialize(&mut b, 152);
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    create_space(&mut a, &mut ops, "Work");
    create_space(&mut a, &mut ops, "Home");
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    let (first, kf, second, ks) = if first_is_a {
        (&mut a, &ka, &mut b, &kb)
    } else {
        (&mut b, &kb, &mut a, &ka)
    };
    let Outcome::Created { .. } = command(
        first,
        &mut ops,
        Command::CreatePins(pins::Create {
            owner: pins::Owner::App,
            scope_generation: generation(first),
            entries: vec![pins::NewPin {
                panes: Vec::new(),
                title: "shared".into(),
                url: phi_core::bookmarks::creation::UrlInput::Serialized(
                    "https://p3b.test/shared".into(),
                ),
                partner: None,
                layout: None,
            }],
            index: Some(0),
        }),
    ) else {
        panic!("{ctx}: pin")
    };
    replica::settle(first, kf, second, ks, &mut server, &mut ops, 25);
    let apply = apply_request(first, &mut ops, Scope::Space);
    assert!(matches!(
        first.execute_at(first.token(), &apply, date()).unwrap(),
        Outcome::Changed(_)
    ));
    replica::settle(first, kf, second, ks, &mut server, &mut ops, 25);
    let spaces: Vec<String> = first
        .db
        .prepare("SELECT local_id FROM spaces WHERE name IN ('Work','Home') ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let (home, work) = (spaces[0].clone(), spaces[1].clone());
    let space_owner = |space: &str| pins::Owner::Space {
        profile: default_profile(),
        space: if space == "default-space" {
            SpaceRef::Default
        } else {
            SpaceRef::Space(LocalSpaceId::new(space.into()).unwrap())
        },
    };
    let copies = rows(first, 2);
    assert_eq!(copies.len(), 3, "{ctx}: {copies:?}");
    let lineage = copies[0].2.clone();
    // Three single-source signatures of one lineage: which one is ordinal
    // zero depends only on the order.
    for (space, title) in [(&work, "work edit"), (&home, "home edit")] {
        let row = copies.iter().find(|r| &r.1 == space).unwrap().0.clone();
        let outcome = command(
            first,
            &mut ops,
            Command::EditPin(pins::Edit {
                id: LocalTabId::new(row).unwrap(),
                owner: space_owner(space),
                scope_generation: generation(first),
                title: Some(title.into()),
                url: None,
            }),
        );
        assert!(matches!(outcome, Outcome::Changed(_)), "{ctx}: {outcome:?}");
    }
    replica::settle(first, kf, second, ks, &mut server, &mut ops, 25);
    // Local-only state on the converting replica, never published before the
    // conversion: "other" in Default and Home with one lineage (as left by an
    // earlier local scope conversion) and a local-only difference on the
    // Home copy. Synthetic fixture rows, not reachable by one command.
    let mut others = Vec::new();
    for space in ["default-space", home.as_str()] {
        let Outcome::Created { ids, .. } = command(
            first,
            &mut ops,
            Command::CreatePins(pins::Create {
                owner: space_owner(space),
                scope_generation: generation(first),
                entries: vec![pins::NewPin {
                    panes: Vec::new(),
                    title: "other".into(),
                    url: phi_core::bookmarks::creation::UrlInput::Serialized(
                        "https://p3b.test/other".into(),
                    ),
                    partner: None,
                    layout: None,
                }],
                index: Some(1),
            }),
        ) else {
            panic!("{ctx}: other")
        };
        others.push(ids[0].as_str().to_owned());
    }
    first
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE tab_rows SET pin_lineage=(SELECT pin_lineage FROM tab_rows WHERE local_id=?1),secondary_title='local note' WHERE local_id=?2",
                [others[0].as_str(), others[1].as_str()],
            )?;
            Ok(())
        })
        .unwrap();
    // The legacy local order (no preference: local Space ID) disagrees
    // between the replicas here, so this witness discriminates the orders.
    let legacy_winner = |store: &Store<'_, '_>| -> String {
        store
            .db
            .query_row(
                "SELECT title FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=2 AND pin_dormant=0 AND pin_lineage=? ORDER BY pin_owner_id LIMIT 1",
                [lineage.as_bytes()],
                |r| r.get(0),
            )
            .unwrap()
    };
    if !legacy {
        assert_ne!(legacy_winner(first), legacy_winner(second), "{ctx}");
    }
    let apply = apply_request(first, &mut ops, Scope::Profile);
    let refused = first.execute_at(first.token(), &apply, date()).unwrap();
    assert!(
        matches!(
            refused,
            Outcome::Rejected {
                reason: Rejection::ScopeApplicationBlocked,
                ..
            }
        ),
        "{ctx}: {refused:?}"
    );
    let record = first
        .capture_pin_scope_repair(first.token())
        .unwrap()
        .expect("non-coupled case");
    let mut listed: Vec<_> = record
        .contributions
        .iter()
        .map(|c| c.source.as_str().to_owned())
        .collect();
    listed.sort();
    others.sort();
    assert_eq!(
        listed, others,
        "{ctx}: \"other\" only; \"shared\" stays native"
    );
    assert!(record.inputs.is_empty(), "{ctx}: no input, not coupled");
    let (format, raw) = case_row(first);
    if legacy {
        assert_eq!(format, 1, "{ctx}");
        assert!(raw.starts_with(b"phi-pin-scope-repair-source-v1\0"));
    } else {
        assert_eq!(format, 8, "{ctx}");
        assert!(raw.starts_with(b"phi-pin-scope-repair-source-v7\0"));
    }
    let decided = decide_all(first, &mut ops, &record, keep);
    assert!(matches!(
        first.execute_at(first.token(), &decided, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    // The refused Apply has its own receipt; the decided Apply is a new
    // request for the same transition.
    let apply = Request {
        operation: ops.next(),
        ..apply
    };
    let done = first.execute_at(first.token(), &apply, date()).unwrap();
    assert!(matches!(done, Outcome::Changed(_)), "{ctx}: {done:?}");
    let (format, evidence) = proofs(first).pop().unwrap();
    if legacy {
        assert_eq!(format, 10, "{ctx}: bare v10, legacy order");
        assert!(evidence.starts_with(b"phi-pin-scope-conversion-v10\0"));
    } else {
        assert_eq!(format, 22, "{ctx}: v22 around v10");
        assert!(
            crate::data::tests::v22_body(&evidence).starts_with(b"phi-pin-scope-conversion-v10\0")
        );
    }
    if legacy {
        // The legacy record still recomputes: it mounts and replays exactly.
        drop(a);
        drop(b);
        let control = if first_is_a { &mut ca } else { &mut cb };
        let path = if first_is_a { &fa.path } else { &fb.path };
        let mut store = Store::open(control, path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            done,
            "{ctx}"
        );
        crate::data::tests::LEGACY_ORDINAL_ORDER.with(|o| o.set(false));
        return;
    }
    // Ordinal zero of "shared" is the variant whose Space ranks first (A27);
    // both replicas evaluate the rule to the same winner.
    let winner = |store: &Store<'_, '_>| {
        let local = |name: &str| -> String {
            store
                .db
                .query_row("SELECT local_id FROM spaces WHERE name=?", [name], |r| {
                    r.get(0)
                })
                .unwrap()
        };
        [
            (space_rank(store, "default-space"), "shared"),
            (space_rank(store, &local("Work")), "work edit"),
            (space_rank(store, &local("Home")), "home edit"),
        ]
        .into_iter()
        .min()
        .unwrap()
        .1
    };
    assert_eq!(winner(first), winner(second), "{ctx}");
    assert_eq!(
        by_lineage(first, 1).get(&lineage).map(String::as_str),
        Some(winner(first)),
        "{ctx}: ordinal zero"
    );
    for _ in 0..3 {
        replica::round(first, kf, &mut server, &mut ops, 25);
    }
    drop(replica::pull(second, ks, &server, 25));
    let progress = second
        .follow_pin_scope_at(second.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(
        matches!(progress, Progress::Applied { .. }),
        "{ctx}: automatic merge, no prompt: {progress:?}"
    );
    let shared: BTreeMap<_, _> = by_lineage(first, 1)
        .into_iter()
        .filter(|(_, t)| t != "other")
        .collect();
    assert_eq!(shared.len(), 3, "{ctx}: {shared:?}");
    for (l, t) in &shared {
        assert_eq!(
            by_lineage(second, 1).get(l),
            Some(t),
            "{ctx}: the follower reproduces both \"shared\" identities"
        );
    }
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    let (first, second) = if first_is_a { (&a, &b) } else { (&b, &a) };
    assert_eq!(repairs(first), (0, 1), "{ctx}: only the decided case");
    assert_eq!(repairs(second), (0, 0), "{ctx}: no case on the follower");
    let live = published(&server, Scope::Profile);
    let lineages: std::collections::BTreeSet<_> = live.iter().map(|(l, _)| l).collect();
    assert_eq!(
        lineages.len(),
        live.len(),
        "{ctx}: one identity per Pin: {live:?}"
    );
    // The three "shared" variants, plus both "other" copies under fresh
    // identities when kept (none when archived).
    assert_eq!(live.len(), if keep { 5 } else { 3 }, "{ctx}: {live:?}");
    assert_eq!(by_lineage(&a, 1), by_lineage(&b, 1), "{ctx}");
    assert_eq!(
        by_lineage(&a, 1),
        live.into_iter().collect::<BTreeMap<_, _>>(),
        "{ctx}"
    );
    drop(a);
    drop(b);
    let a = Store::open(&mut ca, &fa.path).unwrap();
    let b = Store::open(&mut cb, &fb.path).unwrap();
    assert_eq!(by_lineage(&a, 1), by_lineage(&b, 1), "{ctx}");
}

#[test]
fn accept_p3_explicit_no_input_repair_converges_in_both_device_orders() {
    for (first_is_a, keep) in [(true, false), (false, true), (true, true), (false, false)] {
        explicit(first_is_a, false, keep);
    }
}

#[test]
fn accept_p3_explicit_no_input_repair_under_the_legacy_writer_still_recomputes() {
    for first_is_a in [true, false] {
        explicit(first_is_a, true, true);
    }
}
