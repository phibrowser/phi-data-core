//! Kind-35 v5/v6 two-replica witness (2026-11-03): ordinal-zero rules (a)/(b)
//! inside the explicit-repair (v16/v17) path. New captures are source v6, so
//! the case and its v16 Apply use the replica-independent ordinal order
//! (kind-31 v22 inside the v20 name); the Work Space is created on replica A
//! and materialized on B. Replica A converts Space Pins to
//! Profile scope and publishes them; replica B holds them while its own
//! conversion needs a case for one Pin variant with a positive-ordinal
//! signature mismatch. B's case lists only that variant; B's other Pins merge
//! into A's identities under rule (a) and rule (b). Both replicas settle at the
//! strict fixed point with exactly one published identity per Pin.
use super::replica_harness::{self as replica, Operations, Service};
use super::*;
use crate::data::pin_scope::follower::{Progress, Trigger};
use phi_core::{
    pins::{
        self, Scope,
        scope::{
            ApplyScope, ChangeScope,
            repair::{Action, Choice, Decision},
        },
    },
    wire::{EntityKind, PinOwner, commits, value},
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
fn settle(
    a: &mut Store<'_, '_>,
    ka: &DevicePrivateKey,
    b: &mut Store<'_, '_>,
    kb: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
) {
    replica::settle(a, ka, b, kb, server, ops, 25)
}
fn generation(store: &Store<'_, '_>) -> phi_core::ids::Generation {
    store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .generation
}
/// Rule bytes of a v20 body wrapper (documented layout), in entry order.
fn v20_rules(raw: &[u8]) -> Vec<u8> {
    const V20: &[u8] = b"phi-pin-scope-conversion-v20\0";
    assert!(raw.starts_with(V20));
    let u64_at = |at: usize| u64::from_be_bytes(raw[at..at + 8].try_into().unwrap()) as usize;
    let mut at = V20.len();
    let inner = u64_at(at);
    at += 8;
    // The A27 order wrapper (v22) around the v16 body of a kind-35 v6 case.
    let body = crate::data::tests::v22_body(&raw[at..at + inner]);
    assert!(body.starts_with(b"phi-pin-scope-conversion-v16\0"));
    at += inner;
    let count = u64_at(at);
    at += 8;
    let mut rules = Vec::new();
    for _ in 0..count {
        at += 8; // candidate
        for _ in 0..3 {
            at += 8 + u64_at(at); // row, key, server ID
        }
        at += 8 + 32; // server version, payload digest
        rules.push(raw[at]);
        at += 1 + 8; // rule, generation
    }
    assert_eq!(at, raw.len());
    rules
}
/// Local Pin rows (id, owner id, lineage, title) of one owner kind.
fn rows(store: &Store<'_, '_>, kind: i64) -> Vec<(String, String, String, String)> {
    store
        .db
        .prepare("SELECT local_id,pin_owner_id,pin_lineage,title FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=? AND pin_dormant=0 ORDER BY local_id")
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
fn choose(store: &mut Store<'_, '_>, ops: &mut Operations, target: Scope) -> Request {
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
            preferred_space: None,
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
fn edit(store: &mut Store<'_, '_>, ops: &mut Operations, row: &str, owner: &str, title: &str) {
    let space = if owner.is_empty() {
        SpaceRef::Default
    } else {
        SpaceRef::Space(LocalSpaceId::new(owner.into()).unwrap())
    };
    let outcome = command(
        store,
        ops,
        Command::EditPin(pins::Edit {
            id: LocalTabId::new(row.into()).unwrap(),
            owner: pins::Owner::Space {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                space,
            },
            scope_generation: generation(store),
            title: Some(title.into()),
            url: None,
        }),
    );
    assert!(matches!(outcome, Outcome::Changed(_)), "edit: {outcome:?}");
}
fn decide(
    store: &Store<'_, '_>,
    ops: &mut Operations,
    record: &pin_scope::RepairInspection,
    keep: bool,
) -> Request {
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
/// Local ID of the one non-default Space (materialized from the service).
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
/// Live Profile Pins published to the service, by lineage.
fn published(server: &Service) -> Vec<(String, String)> {
    let mut all: Vec<_> = server
        .entities(commits::Kind::Pin)
        .into_iter()
        .filter_map(|e| match e.kind {
            Some(EntityKind::PinTab(pin)) if matches!(pin.owner, PinOwner::Profile(_)) => {
                Some((pin.pin_uuid.clone(), value(&pin.title).str().to_owned()))
            }
            _ => None,
        })
        .collect();
    all.sort();
    all
}

#[test]
fn accept_p1_coupled_repair_merges_ordinal_zero_pins_across_two_replicas() {
    for (first_is_a, keep) in [(true, false), (false, true), (true, true), (false, false)] {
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
        // A second synced Space: each App Pin gets one copy per Space owner.
        // Replica A creates it and B materializes it from the service, so
        // their local Space IDs order differently around `default-space`; the
        // replica-independent ordinal order (kind-31 v22, kind-35 v6) ranks
        // the Spaces by account identity instead.
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops);
        let Outcome::SpaceCreated { .. } = command(
            &mut a,
            &mut ops,
            Command::CreateSpace(phi_core::commands::CreateSpace {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                name: "Work".into(),
                color_hex: "#456".into(),
                icon_name: "work".into(),
                root_title: "Bookmarks".into(),
                after: None,
            }),
        ) else {
            panic!("space")
        };
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops);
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
                    title: "shared zero".into(),
                    url: phi_core::bookmarks::creation::UrlInput::Serialized(
                        "https://p1.test/zero".into(),
                    ),
                    partner: None,
                    layout: None,
                }],
                index: Some(0),
            }),
        ) else {
            panic!("pins")
        };
        settle(first, kf, second, ks, &mut server, &mut ops);
        let apply = choose(first, &mut ops, Scope::Space);
        assert!(matches!(
            first.execute_at(first.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        settle(first, kf, second, ks, &mut server, &mut ops);
        let space_rows = rows(first, 2);
        assert_eq!(space_rows.len(), 2, "{space_rows:?}");
        assert_eq!(rows(second, 2).len(), 2);
        // The first replica edits the Default copy of "shared zero": two
        // signatures share that lineage. Ordinal zero (A27 owner-identity
        // order) is the Work copy on every replica: both record Work bound to
        // its account UUID (`0108fedb-…`), which sorts before the default
        // Space's wire name `default-space`, although Work's local ID sorts
        // before `default-space` only on A. The Default copy takes a positive
        // ordinal.
        let zero_lineage = space_rows
            .iter()
            .find(|r| r.3 == "shared zero")
            .unwrap()
            .2
            .clone();
        let in_default = |store: &Store<'_, '_>| {
            let row = rows(store, 2)
                .into_iter()
                .find(|r| r.1 == "default-space" && r.2 == zero_lineage)
                .unwrap();
            (row.0, String::new())
        };
        let (row, _) = in_default(first);
        edit(first, &mut ops, &row, "", "default edit");
        let owner = work_local(first);
        // Equal copies under two owners never collapse silently (their wire
        // identities differ), so the rule (a) Pin "shared one" is created in
        // the Work Space only.
        let Outcome::Created { .. } = command(
            first,
            &mut ops,
            Command::CreatePins(pins::Create {
                owner: pins::Owner::Space {
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    space: SpaceRef::Space(LocalSpaceId::new(owner.clone()).unwrap()),
                },
                scope_generation: generation(first),
                entries: vec![pins::NewPin {
                    panes: Vec::new(),
                    title: "shared one".into(),
                    url: phi_core::bookmarks::creation::UrlInput::Serialized(
                        "https://p1.test/one".into(),
                    ),
                    partner: None,
                    layout: None,
                }],
                index: Some(0),
            }),
        ) else {
            panic!("work pin")
        };
        settle(first, kf, second, ks, &mut server, &mut ops);
        assert_eq!(rows(second, 2).len(), 3);
        // The second replica edits the same Default copy offline, before it
        // learns the scope choice: its positive variant's signature differs.
        let second_work = in_default(second);
        edit(
            second,
            &mut ops,
            &second_work.0,
            &second_work.1,
            "offline edit",
        );
        // The first replica converts to Profile scope and publishes.
        let apply = choose(first, &mut ops, Scope::Profile);
        let converted = first.execute_at(first.token(), &apply, date()).unwrap();
        assert!(matches!(converted, Outcome::Changed(_)), "{converted:?}");
        for _ in 0..3 {
            replica::round(first, kf, &mut server, &mut ops, 25);
        }
        let derived = published(&server);
        assert_eq!(derived.len(), 3, "{derived:?}");
        // The second replica pulls without publishing and follows.
        drop(replica::pull(second, ks, &server, 25));
        let progress = second
            .follow_pin_scope_at(second.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        let Progress::RepairRequired { case, .. } = progress else {
            panic!("first_is_a={first_is_a}: {progress:?}")
        };
        let record = second
            .capture_pin_scope_repair(second.token())
            .unwrap()
            .unwrap();
        assert_eq!(record.case, case);
        let listed: Vec<_> = record
            .contributions
            .iter()
            .map(|c| c.source.as_str().to_owned())
            .collect();
        assert_eq!(
            listed,
            vec![second_work.0.clone()],
            "first_is_a={first_is_a}: only the mismatched positive variant"
        );
        let (format, raw): (i64, Vec<u8>) = second
            .db
            .query_row(
                "SELECT format_version,evidence FROM lifecycle_journals WHERE kind=35",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(format, 7);
        assert!(raw.starts_with(b"phi-pin-scope-repair-source-v6\0"));
        let choice = decide(second, &mut ops, &record, keep);
        assert!(matches!(
            second.execute_at(second.token(), &choice, date()).unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let progress = second
            .follow_pin_scope_at(second.token(), 0, Trigger::ExplicitRetry, Some(date()))
            .unwrap();
        assert!(
            matches!(progress, Progress::Applied { .. }),
            "first_is_a={first_is_a}: {progress:?}"
        );
        // Rules (b) and (a) are named around the v16 body.
        let (format, evidence): (i64, Vec<u8>) = second
            .db
            .query_row(
                "SELECT format_version,evidence FROM lifecycle_journals WHERE kind=31 ORDER BY expected_revision DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(format, 20, "first_is_a={first_is_a}");
        let mut rules = v20_rules(&evidence);
        rules.sort();
        assert_eq!(rules, vec![1, 2], "rule (a) and rule (b) named around v16");
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops);
        // One published identity per Pin: the two ordinal-zero Pins, A's
        // positive variant and (KeepNew) B's own copy under a fresh identity.
        let live = published(&server);
        let lineages: std::collections::BTreeSet<_> = live.iter().map(|(l, _)| l).collect();
        assert_eq!(
            lineages.len(),
            live.len(),
            "no duplicate identity: {live:?}"
        );
        assert_eq!(
            live.len(),
            if keep { 4 } else { 3 },
            "first_is_a={first_is_a} keep={keep}: {live:?}"
        );
        for store in [&a, &b] {
            assert_eq!(
                rows(store, 1).len(),
                live.len(),
                "no duplicate Profile Pins"
            );
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1 AND pin_dormant=0 AND pin_lineage=?",
                        [zero_lineage.as_bytes()],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                1,
                "the ordinal-zero Pin merged into one identity"
            );
        }
        let titles: Vec<_> = live.iter().map(|(_, t)| t.as_str()).collect();
        assert!(titles.contains(&"shared zero") && titles.contains(&"shared one"));
        assert_eq!(
            titles.contains(&"offline edit"),
            keep,
            "KeepNew publishes the local variant under a fresh identity"
        );
        drop(a);
        drop(b);
        let a = Store::open(&mut ca, &fa.path).unwrap();
        let b = Store::open(&mut cb, &fb.path).unwrap();
        assert_eq!(rows(&a, 1).len(), rows(&b, 1).len());
    }
}
