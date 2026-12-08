//! The inbound acceptance version (M5 W8; sync design, "Inbound acceptance
//! version"). No importer exists yet, so synthetic stand-ins model a store
//! that a legacy client left: a paired store whose `sync_state` is put at an
//! acceptance version and whose type-2000 marker stands past an App rule
//! (`app:<bundle id>`) on the synthetic service, which that client refused and
//! of which it recorded nothing (no cursor, no row, no held arrival). The
//! cases mirror Mac `URLRuleKindTests` at 48d4c4a6 (`makeAcceptanceFixture`):
//! (a) an outdated version replays once from a nil marker, lands the rule and
//! latches; (b) the next round continues from the replay's marker; (b') a
//! current version never replays; (c) a failed latch leaves the version
//! unlatched, pulls nothing, and the next round replays and latches.
use super::replica_harness::*;
use super::*;
use crate::data::sync::publish;
use phi_core::{
    rules::{self, Content, Target},
    sync::INBOUND_ACCEPTANCE_VERSION,
    wire::{EntityKind, PhiEntity, Scalar, SettingValue, UrlRuleEntity, commits, updates},
};

const APP_RULE_HOST: &str = "app:com.example.mail";
const LIMIT: usize = 25;
const CURRENT: i64 = INBOUND_ACCEPTANCE_VERSION as i64;

fn rule(id: &str, host: &str) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::UrlRule(UrlRuleEntity {
            rule_uuid: id.into(),
            host: Some(SettingValue::string(host, 200)),
            path_prefix: Some(SettingValue::string("/", 200)),
            ask: Some(SettingValue {
                value: Some(Scalar::Bool(false)),
                updated_at_ms: 200,
                unknown: vec![0x78, 5],
            }),
            target_space_uuid: Some(SettingValue::string("incognito-space", 200)),
            rank: Some(SettingValue::string("F", 200)),
            created_at_ms: 100,
            source: 3,
            unknown: vec![0x78, 2],
        })),
        unknown: vec![0xa0, 6, 1],
    }
    .encode()
}
/// A marker of the synthetic service's format, standing at `version`.
fn marker(version: u64) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(format!("v1|2000|{version}"))
        .into_bytes()
}
fn state(store: &Store<'_, '_>) -> sync::State {
    store.sync_state(store.token()).unwrap().unwrap()
}
fn app_rules(store: &Store<'_, '_>) -> Vec<String> {
    store
        .db
        .prepare("SELECT host FROM url_rules WHERE deleted_at IS NULL AND host LIKE 'app:%' ORDER BY host")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn rows(store: &Store<'_, '_>, sql: &str) -> Vec<Vec<rusqlite::types::Value>> {
    let mut q = store.db.prepare(sql).unwrap();
    let n = q.column_count();
    q.query_map([], |r| (0..n).map(|i| r.get(i)).collect())
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
/// The synthetic stand-in's one raw write: the acceptance version and,
/// optionally, the marker a legacy client left, with the storage sequence
/// advanced so that the next mount sees data ahead of its checkpoint.
fn put(store: &Store<'_, '_>, version: i64, walked: Option<&[u8]>) {
    store
        .db
        .execute(
            "UPDATE sync_state SET inbound_acceptance_version=?,marker=coalesce(?,marker) WHERE singleton=1",
            params![version, walked],
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
}

/// A paired store that settled with the service, then the service's App rule
/// that a legacy client refused: the store's marker walks past it to
/// `walked`, and its version is put at `version`. A fresh pairing writes the
/// current version and replays only once, at generation 1 (criterion (3)).
fn prepare(f: &Fixture, server: &mut Service, ops: &mut Operations, version: i64) -> Prepared {
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let key = initialize(&mut store, 111);
    assert_eq!(state(&store).inbound_acceptance_version, CURRENT);
    assert_eq!(state(&store).replay_generation, 1);
    server.seed_profile(&store);
    round(&mut store, &key, server, ops, LIMIT);
    round(&mut store, &key, server, ops, LIMIT);
    let settled = state(&store);
    assert!(settled.full_replay_complete && !settled.replay_in_progress);
    assert_eq!(
        (
            settled.replay_generation,
            settled.inbound_acceptance_version
        ),
        (1, CURRENT),
        "a fresh store's initial replay is its only replay"
    );
    server.seed(commits::Kind::UrlRule, &rule("r1", APP_RULE_HOST));
    let latest = server.rows.values().map(|r| r.version).max().unwrap();
    let walked = marker(latest + 2);
    put(&store, version, Some(&walked));
    Prepared {
        key,
        walked,
        generation: settled.replay_generation,
    }
}
struct Prepared {
    key: DevicePrivateKey,
    walked: Vec<u8>,
    generation: i64,
}
/// One round whose pull bodies are kept: drain, publish what there is, end.
fn observed_round(
    store: &mut Store<'_, '_>,
    key: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
) -> Vec<Vec<u8>> {
    let proof = fresh(store, key);
    let h = begin_observed(store, key, &proof);
    let mut bodies = Vec::new();
    loop {
        let a = store.issue_sync_pull(store.token(), &h).unwrap();
        bodies.push(a.body().to_vec());
        let body = server.pull(a.body(), LIMIT);
        match finish_body(store, a, &body, key) {
            sync::Progress::More => {}
            sync::Progress::Drained { .. } => break,
            other => panic!("{other:?}"),
        }
    }
    while let Some(attempt) = next(store, &h, key, ops) {
        let body = server.commit(attempt.device_id(), attempt.body());
        assert_eq!(accept(store, attempt, &body), publish::Progress::Accepted);
    }
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    bodies
}
fn finish_body(
    store: &mut Store<'_, '_>,
    a: sync::PullAttempt,
    body: &[u8],
    key: &DevicePrivateKey,
) -> sync::Progress {
    store
        .finish_sync_pull(
            a,
            HttpResponse {
                headers: &[],
                received: ReceivedAt {
                    wall_ms: 1000,
                    monotonic_ms: store.sync_session.observed_time(),
                },
                status: 200,
                body,
            },
            key,
        )
        .unwrap()
}
fn from(marker: &[u8]) -> Vec<u8> {
    updates::request(marker, "birthday").unwrap()
}
/// Mac `assertAppRuleLanded`: the rule lands with its server association,
/// the version is latched, the replay drained, and the rule is not echoed.
fn assert_app_rule_landed(store: &Store<'_, '_>, server: &Service, generation: i64) {
    assert_eq!(app_rules(store), [APP_RULE_HOST]);
    let tag = phi_core::sync::prepared::EntityKey::from_payload(&rule("r1", APP_RULE_HOST))
        .unwrap()
        .tag()
        .unwrap();
    let (server_id, payload): (String, Vec<u8>) = store
        .db
        .query_row(
            "SELECT server_id,server_payload FROM entity_cursors WHERE kind=5 AND identity=CAST('r1' AS BLOB)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(server_id, server.rows[&tag].id);
    assert_eq!(payload, rule("r1", APP_RULE_HOST), "exact server bytes");
    let s = state(store);
    assert_eq!(
        s.inbound_acceptance_version, CURRENT,
        "the version is latched"
    );
    assert!(
        s.full_replay_complete && !s.replay_in_progress,
        "the replay drained"
    );
    assert_eq!(s.replay_generation, generation + 1, "one replay");
    assert!(
        !server
            .deliveries
            .iter()
            .any(|d| d.body.windows(tag.len()).any(|w| w == tag.as_bytes())),
        "a landed rule is not echoed back"
    );
}

/// (a), criterion (1): a store at version 0 replays type 2000 once from a nil
/// marker, lands the App rule that its marker had passed, and latches the
/// version; the replay persists its own page marker.
#[test]
fn an_outdated_acceptance_version_replays_once_and_lands_the_passed_app_rule() {
    let f = Fixture::new();
    let mut server = Service::default();
    let mut ops = Operations::default();
    let p = prepare(&f, &mut server, &mut ops, 0);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(state(&store).inbound_acceptance_version, 0);
    assert!(app_rules(&store).is_empty());
    let bodies = observed_round(&mut store, &p.key, &mut server, &mut ops);
    assert_eq!(bodies[0], from(&[]), "the round starts from a nil marker");
    assert_app_rule_landed(&store, &server, p.generation);
    let latest = server.rows.values().map(|r| r.version).max().unwrap();
    assert_eq!(state(&store).marker, Some(marker(latest)));
    assert_ne!(state(&store).marker, Some(p.walked));
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_app_rule_landed(&store, &server, p.generation);
}

/// (b), criterion (2): the round after the replay pulls from the replay's
/// marker and never writes a nil marker again.
#[test]
fn a_latched_acceptance_version_never_resets_the_marker_again() {
    let f = Fixture::new();
    let mut server = Service::default();
    let mut ops = Operations::default();
    let p = prepare(&f, &mut server, &mut ops, 0);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    observed_round(&mut store, &p.key, &mut server, &mut ops);
    let after = state(&store).marker.unwrap();
    for _ in 0..2 {
        let bodies = observed_round(&mut store, &p.key, &mut server, &mut ops);
        assert_eq!(
            bodies,
            [from(&after)],
            "an incremental pull from the replay's marker"
        );
        assert_app_rule_landed(&store, &server, p.generation);
    }
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let bodies = observed_round(&mut store, &p.key, &mut server, &mut ops);
    assert_eq!(bodies, [from(&after)]);
    assert_app_rule_landed(&store, &server, p.generation);
}

/// (b'), criteria (3) and (5): a store already at the current version (a
/// fresh store, or one created at version 1 as a version-1 Mac import would
/// be) never arms the replay: the App rule behind its marker is not pulled.
#[test]
fn a_store_at_the_current_acceptance_version_does_not_replay() {
    let f = Fixture::new();
    let mut server = Service::default();
    let mut ops = Operations::default();
    let p = prepare(&f, &mut server, &mut ops, CURRENT);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    for _ in 0..2 {
        let bodies = observed_round(&mut store, &p.key, &mut server, &mut ops);
        assert_eq!(bodies, [from(&p.walked)], "no replay");
        let s = state(&store);
        assert_eq!(s.marker, Some(p.walked.clone()));
        assert_eq!(
            (s.replay_generation, s.inbound_acceptance_version),
            (p.generation, CURRENT)
        );
        assert!(app_rules(&store).is_empty());
    }
}

/// A build with a lower constant never lowers the stored value: a store that a
/// newer build latched above this build's constant is neither armed nor
/// rewritten.
#[test]
fn a_build_with_a_lower_constant_neither_replays_nor_lowers_the_version() {
    let f = Fixture::new();
    let mut server = Service::default();
    let mut ops = Operations::default();
    let p = prepare(&f, &mut server, &mut ops, CURRENT + 1);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let bodies = observed_round(&mut store, &p.key, &mut server, &mut ops);
    assert_eq!(bodies, [from(&p.walked)]);
    let s = state(&store);
    assert_eq!(
        (s.replay_generation, s.inbound_acceptance_version),
        (p.generation, CURRENT + 1)
    );
    assert!(app_rules(&store).is_empty());
}

/// (c), criterion (4) in process: a fault between the marker reset and the
/// latch rolls the whole arming back (old marker, old version, old flags, no
/// storage change), no pull is issued, and the next round replays from a nil
/// marker and latches.
#[test]
fn a_failed_acceptance_latch_rolls_back_and_the_next_round_replays() {
    let f = Fixture::new();
    let mut server = Service::default();
    let mut ops = Operations::default();
    let p = prepare(&f, &mut server, &mut ops, 0);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before_state = state(&store);
    let flags = "SELECT * FROM kind_sync_state ORDER BY kind";
    let before_flags = rows(&store, flags);
    let proof = fresh(&mut store, &p.key);
    let now = store.sync_session.observed_time();
    store
        .request_sync(store.token(), now, phi_core::sync::schedule::Demand::User)
        .unwrap();
    let inventory = store
        .begin_sync_round(store.token(), current_domain(&store), &proof, &p.key, now)
        .unwrap();
    let handle = inventory.handle().clone();
    let before = f.scan();
    let sent = server.deliveries.len();
    store.failure = Some(Failure::SyncAcceptanceLatch);
    assert_eq!(
        store.finish_sync_inventory(
            inventory,
            InventoryResult::Observed(vec![NativeProfile {
                id: LocalProfileId::new("Default".into()).unwrap(),
                name: "Local".into(),
                device_only: false
            }]),
        ),
        Err(Error::Storage(None))
    );
    store.failure = None;
    assert_eq!(f.scan(), before, "one transaction, rolled back");
    assert_eq!(state(&store), before_state);
    assert_eq!(state(&store).inbound_acceptance_version, 0, "unlatched");
    assert_eq!(rows(&store, flags), before_flags);
    assert!(
        store.issue_sync_pull(store.token(), &handle).is_err(),
        "no page is pulled"
    );
    assert_eq!(server.deliveries.len(), sent);
    assert!(app_rules(&store).is_empty());
    let bodies = observed_round(&mut store, &p.key, &mut server, &mut ops);
    assert_eq!(bodies[0], from(&[]), "the retry replays from a nil marker");
    assert_app_rule_landed(&store, &server, p.generation);
}

/// Criterion (4) across a process interruption, as the repository's other
/// interruption witnesses: a child process opens the store, runs the
/// round-entry arming inside one write transaction and exits between the
/// marker reset and the latch. The file is unchanged; the next round replays
/// from a nil marker and latches.
#[test]
fn a_process_exit_between_the_marker_reset_and_the_latch_leaves_the_old_state() {
    let f = Fixture::new();
    let mut server = Service::default();
    let mut ops = Operations::default();
    let p = prepare(&f, &mut server, &mut ops, 0);
    let before = f.scan();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "data::tests::sync_tests::acceptance::acceptance_latch_crash_child",
            "--nocapture",
        ])
        .env("PHI_ACCEPTANCE_CRASH_DIR", &f.dir)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(71),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(f.scan(), before);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let s = state(&store);
    assert_eq!(
        (s.marker, s.inbound_acceptance_version, s.replay_generation),
        (Some(p.walked.clone()), 0, p.generation)
    );
    let bodies = observed_round(&mut store, &p.key, &mut server, &mut ops);
    assert_eq!(bodies[0], from(&[]));
    assert_app_rule_landed(&store, &server, p.generation);
}

#[test]
fn acceptance_latch_crash_child() {
    let Ok(dir) = std::env::var("PHI_ACCEPTANCE_CRASH_DIR") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let mut lock = locking::AccountLock::acquire(&dir).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &dir.join("data.sqlite")).unwrap();
    let tx = store
        .db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    let state = crate::data::sync::read_state(&tx).unwrap().unwrap();
    assert_eq!(state.inbound_acceptance_version, 0);
    crate::data::sync::arm_entry_replay(&tx, &state, false, || {
        let reset: bool = tx
            .query_row("SELECT marker IS NULL AND replay_in_progress=1 AND inbound_acceptance_version=0 FROM sync_state", [], |r| r.get(0))
            .unwrap();
        assert!(reset, "the marker reset ran and the latch did not");
        std::process::exit(71)
    })
    .unwrap();
    unreachable!("the child exits between the reset and the latch");
}

/// A replay already in progress (here the initial replay of a fresh
/// enrollment, generation 1) started from a nil marker in this core, so an
/// outdated version only latches: the drain is not restarted, its marker is
/// kept and the generation stays 1.
#[test]
fn an_outdated_version_during_a_replay_in_progress_only_latches() {
    let f = Fixture::new();
    let mut server = Service::default();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let key = initialize(&mut store, 111);
    server.seed_profile(&store);
    server.seed(commits::Kind::UrlRule, &rule("r1", APP_RULE_HOST));
    server.seed(commits::Kind::UrlRule, &rule("r2", "app:com.example.chat"));
    // The first page of the initial replay, then the round ends mid-drain.
    let proof = fresh(&mut store, &key);
    let h = begin_observed(&mut store, &key, &proof);
    let a = store.issue_sync_pull(store.token(), &h).unwrap();
    assert_eq!(a.body(), updates::request(&[], "").unwrap());
    let body = server.pull(a.body(), 1);
    assert_eq!(
        finish_body(&mut store, a, &body, &key),
        sync::Progress::More
    );
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    let mid = state(&store);
    assert!(mid.replay_in_progress && !mid.full_replay_complete);
    assert_eq!(mid.replay_generation, 1);
    put(&store, 0, None);
    let proof = fresh(&mut store, &key);
    let h = begin_observed(&mut store, &key, &proof);
    let s = state(&store);
    assert_eq!(
        (
            s.marker.clone(),
            s.replay_generation,
            s.inbound_acceptance_version
        ),
        (mid.marker.clone(), 1, CURRENT),
        "latched without restarting the drain"
    );
    let a = store.issue_sync_pull(store.token(), &h).unwrap();
    assert_eq!(a.body(), from(mid.marker.as_deref().unwrap()));
    store.fail_sync_pull(a).unwrap();
}

/// Criterion (6): the replay is a full drain and publication waits for it. A
/// local rule made before the replay round is not published while the drain
/// has pages left, neither within the round nor in a later round that
/// continues the drain; it is published once the drain completes.
#[test]
fn publication_stays_gated_until_the_acceptance_replay_drains() {
    let f = Fixture::new();
    let mut server = Service::default();
    let mut ops = Operations::default();
    let p = prepare(&f, &mut server, &mut ops, 0);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let request = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command: Command::EditRules(rules::Request {
            creates: vec![rules::Create {
                content: Content {
                    host: "local.example".into(),
                    path: Some("/".into()),
                    ask: true,
                },
                target: Target::Incognito,
                index: None,
            }],
            ..Default::default()
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::RulesCreated { .. }
    ));
    let published = |server: &Service| {
        server.rules().iter().any(|r| {
            matches!(&r.kind, Some(EntityKind::UrlRule(u))
                if wire::value(&u.host) == &SettingValue::string("local.example", wire::value(&u.host).updated_at_ms))
        })
    };
    let sent = server.deliveries.len();
    for round_index in 0..2 {
        let proof = fresh(&mut store, &p.key);
        let h = begin_observed(&mut store, &p.key, &proof);
        let a = store.issue_sync_pull(store.token(), &h).unwrap();
        if round_index == 0 {
            assert_eq!(a.body(), from(&[]), "the replay starts from a nil marker");
        }
        let body = server.pull(a.body(), 1);
        assert_eq!(
            finish_body(&mut store, a, &body, &p.key),
            sync::Progress::More
        );
        assert!(matches!(
            store.prepare_sync_next(store.token(), &h, ops.next(), &p.key),
            Err(Error::SyncRound(round::Error::WrongPhase))
        ));
        assert!(!state(&store).full_replay_complete);
        assert_eq!(state(&store).inbound_acceptance_version, CURRENT);
        assert_eq!(
            state(&store).replay_generation,
            p.generation + 1,
            "armed once"
        );
        store
            .end_sync_round(store.token(), &h, store.sync_session.observed_time())
            .unwrap();
        assert_eq!(server.deliveries.len(), sent, "nothing published");
        assert!(!published(&server));
    }
    round(&mut store, &p.key, &mut server, &mut ops, LIMIT);
    assert!(state(&store).full_replay_complete);
    assert!(published(&server), "published after the drain");
    assert_app_rule_landed(&store, &server, p.generation);
}

/// Account isolation: each account Store latches on its own first round.
#[test]
fn two_accounts_latch_their_acceptance_versions_independently() {
    let fa = Fixture::new_replica("account-a", [81; 16]);
    let fb = Fixture::new_replica("account-b", [82; 16]);
    let (mut sa, mut sb) = (Service::default(), Service::default());
    let (mut oa, mut ob) = (Operations::default(), Operations::default());
    let pa = prepare(&fa, &mut sa, &mut oa, 0);
    let pb = prepare(&fb, &mut sb, &mut ob, 0);
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let b_before = fb.scan();
    let bodies = observed_round(&mut a, &pa.key, &mut sa, &mut oa);
    assert_eq!(bodies[0], from(&[]));
    assert_app_rule_landed(&a, &sa, pa.generation);
    assert_eq!(fb.scan(), b_before, "the other account is untouched");
    assert_eq!(state(&b).inbound_acceptance_version, 0);
    let bodies = observed_round(&mut b, &pb.key, &mut sb, &mut ob);
    assert_eq!(bodies[0], from(&[]));
    assert_app_rule_landed(&b, &sb, pb.generation);
    let bodies = observed_round(&mut a, &pa.key, &mut sa, &mut oa);
    assert_eq!(bodies, [from(state(&a).marker.as_deref().unwrap())]);
}

/// A store that this core wrote already holds its refused input raw (sync
/// design, "Rust today"), yet a version of 0 (as any store of an earlier
/// schema would read if it were upgraded) replays once. That replay is
/// harmless: it only re-delivers. The held refusal stays one row with the
/// same envelope, the landed rule keeps its row and exact cursor, no
/// publication follows, and the version latches.
#[test]
fn the_one_replay_of_a_store_that_held_its_refusals_raw_is_idempotent() {
    let f = Fixture::new();
    let mut server = Service::default();
    let mut ops = Operations::default();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let key = initialize(&mut store, 111);
    server.seed_profile(&store);
    server.seed(commits::Kind::UrlRule, &rule("r0", "landed.example"));
    server.seed(commits::Kind::UrlRule, &rule("bad", "app:a:b"));
    round(&mut store, &key, &mut server, &mut ops, LIMIT);
    round(&mut store, &key, &mut server, &mut ops, LIMIT);
    let held = "SELECT birthday,tag_hash,server_version,server_id,envelope,inferred_kind,reason,key_fingerprint,build_discriminator,disposition,resolved_by_version FROM unreadable_arrivals ORDER BY tag_hash,server_version";
    let landed = "SELECT * FROM url_rules ORDER BY local_id";
    let cursors = "SELECT * FROM entity_cursors WHERE kind=5 ORDER BY identity";
    let held_before = rows(&store, held);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=5 AND disposition=0",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1,
        "the malformed App rule is held raw"
    );
    let (landed_before, cursors_before) = (rows(&store, landed), rows(&store, cursors));
    assert_eq!(landed_before.len(), 1);
    let generation = state(&store).replay_generation;
    put(&store, 0, None);
    let sent = server.deliveries.len();
    let bodies = observed_round(&mut store, &key, &mut server, &mut ops);
    assert_eq!(bodies[0], from(&[]), "the one replay");
    assert_eq!(
        rows(&store, held),
        held_before,
        "no duplicate, same envelope"
    );
    assert_eq!(rows(&store, landed), landed_before);
    assert_eq!(rows(&store, cursors), cursors_before);
    assert_eq!(server.deliveries.len(), sent, "nothing published");
    let s = state(&store);
    assert_eq!(
        (s.inbound_acceptance_version, s.replay_generation),
        (CURRENT, generation + 1)
    );
    assert!(s.full_replay_complete && !s.replay_in_progress);
    let bodies = observed_round(&mut store, &key, &mut server, &mut ops);
    assert_eq!(bodies, [from(s.marker.as_deref().unwrap())], "only once");
}

/// The column has no NULL, no negative value and no default.
#[test]
fn the_acceptance_version_has_no_null_and_no_negative_value() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    initialize(&mut store, 111);
    assert!(
        store
            .db
            .execute("UPDATE sync_state SET inbound_acceptance_version=-1", [])
            .is_err()
    );
    assert!(
        store
            .db
            .execute("UPDATE sync_state SET inbound_acceptance_version=NULL", [])
            .is_err()
    );
    assert_eq!(state(&store).inbound_acceptance_version, CURRENT);
}
