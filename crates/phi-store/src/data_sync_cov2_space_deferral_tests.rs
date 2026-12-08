//! M4 coverage cells, second pass (2026-11-04), cells 2 and 3:
//! - cell 2, the last-default Space hide deferral through independent
//!   replicas, on the remote-arrival path (`Deferral::LastDefault`) and the
//!   local-command path (`Decision::LastUserSpace`);
//! - cell 3, a Store reopen and a real process exit around a replica-level
//!   deletion deferral, for that Space deferral and for a deferred remote
//!   Profile deletion.
//!
//! Every intentional wait is asserted explicitly before it is resolved, and
//! every witness ends at the strict replica fixed point.
use super::replica_harness::{self as replica, Operations, Service};
use super::*;
use crate::data::profile_deletion::{NativeBlockers, Observation as ProfileObservation, remote};
use crate::data::space_deletion::{
    Decision, Deferral, Observation as SpaceObservation, Outcome as Hide,
};
use crate::data::sync::publish::{self, Preparation};
use phi_core::sync::profile_deletion::NativeResult;
use phi_core::{
    commands::CreateSpace,
    ids::{LocalProfileId, LocalSpaceId, ProfileUuid, SpaceUuid},
    wire::commits,
};

const DEFAULT_SPACE: &[u8] = b"default-space";
const ORDINARY: &str = "Ordinary";
const ORDINARY_UUID: &str = "ordinary";
/// Module path of [`cov2_deferral_exit_child`] inside the test binary.
const CHILD: &str = "data::tests::sync_tests::cov2_space_deferral::cov2_deferral_exit_child";

/// What the synthetic host did after a drained pull.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    SpaceDeferred(Vec<u8>, Deferral),
    SpaceHidden(Vec<u8>),
    ProfileDeferred,
    ProfileDeleted,
}
/// Synthetic host observation for one replica: every target present and not
/// importing; Profile blockers as configured.
#[derive(Default)]
struct Host {
    blockers: NativeBlockers,
    wall: i64,
    log: Vec<Event>,
}
impl Host {
    fn at(wall: i64) -> Self {
        Self {
            wall,
            ..Default::default()
        }
    }
}
fn identities(store: &Store<'_, '_>, sql: &str) -> Vec<Vec<u8>> {
    store
        .db
        .prepare(sql)
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
/// The harness host steps (Space materialization, remote Space hide, remote
/// Profile deletion) with this host's answers, recording deferrals instead of
/// panicking on them. Returns how many native effects completed.
fn host_after_pull(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    ops: &mut Operations,
    host: &mut Host,
) -> usize {
    while store
        .materialize_sync_spaces(store.token(), h, 1000)
        .unwrap()
        .more
    {}
    let mut done = 0;
    for identity in identities(
        store,
        "SELECT identity FROM entity_cursors WHERE kind=2 AND pending_tombstone<>0 ORDER BY identity",
    ) {
        let space = SpaceUuid::from_utf8(&identity).unwrap();
        let review = store
            .begin_sync_space_hide(store.token(), h, ops.next(), space, 0)
            .unwrap();
        let observed = SpaceObservation::Present {
            local: review.local().clone(),
            importing: false,
        };
        match store
            .finish_sync_space_hide_review(review, observed, 0, host.wall)
            .unwrap()
        {
            Decision::Dispatch(a) => {
                store
                    .finish_sync_space_hide(a, Hide::Hidden, 0, host.wall)
                    .unwrap();
                host.log.push(Event::SpaceHidden(identity));
                done += 1;
            }
            Decision::Deferred(d) => host.log.push(Event::SpaceDeferred(identity, d)),
        }
    }
    if done > 0 {
        return done;
    }
    for identity in identities(
        store,
        "SELECT identity FROM entity_cursors WHERE kind=6 AND pending_tombstone<>0 AND local_claim IS NOT NULL ORDER BY identity",
    ) {
        let profile = ProfileUuid::from_utf8(&identity).unwrap();
        let review = store
            .begin_sync_profile_deletion(store.token(), h, ops.next(), profile, 0)
            .unwrap();
        let observed = ProfileObservation::Present {
            local: review.local().clone(),
            incarnation: replica::NATIVE_INCARNATION,
            blockers: host.blockers,
        };
        match store
            .finish_sync_profile_deletion_review(review, observed, 0, host.wall)
            .unwrap()
        {
            remote::Work::Delete(a) => {
                store
                    .finish_profile_deletion_at(a, NativeResult::Deleted, 0, host.wall)
                    .unwrap();
                host.log.push(Event::ProfileDeleted);
                done += 1;
            }
            remote::Work::Deferred(_) => host.log.push(Event::ProfileDeferred),
            other => panic!("unexpected remote Profile deletion work: {other:?}"),
        }
    }
    done
}
/// The harness `round` with [`host_after_pull`] above.
fn round(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
    limit: usize,
    host: &mut Host,
) -> usize {
    let before = server.deliveries.len();
    let h = replica::pull(store, private, server, limit);
    let effects = host_after_pull(store, &h, ops, host);
    if effects > 0 {
        return effects;
    }
    for _ in 0..128 {
        let attempt = match store
            .prepare_sync_next(store.token(), &h, ops.next(), private)
            .unwrap()
        {
            Preparation::Ready(p) => store.issue_sync_commit(store.token(), p, private).unwrap(),
            Preparation::Blocked(publish::Block::MetadataPending) => continue,
            Preparation::Blocked(publish::Block::Dependency | publish::Block::PinScope)
            | Preparation::NoChange => {
                return server.deliveries.len() - before;
            }
            other => panic!("unexpected replica preparation: {other:?}"),
        };
        let body = server.commit(attempt.device_id(), attempt.body());
        match replica::accept(store, attempt, &body) {
            publish::Progress::Accepted => {}
            publish::Progress::PullRequired => {
                replica::pull_remaining(store, &h, private, server, limit)
            }
            other => panic!("unexpected replica commit result: {other:?}"),
        }
    }
    panic!("replica publication did not drain")
}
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
fn create_space(store: &mut Store<'_, '_>, ops: &mut Operations, name: &str, wall: i64) -> Vec<u8> {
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
    id.as_str().as_bytes().to_vec()
}
fn global_of(store: &Store<'_, '_>, local: &[u8]) -> Vec<u8> {
    store
        .db
        .query_row(
            "SELECT global_uuid FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=CAST(? AS TEXT)",
            [local],
            |r| r.get(0),
        )
        .unwrap()
}
fn local_of(store: &Store<'_, '_>, global: &[u8]) -> LocalSpaceId {
    if global == DEFAULT_SPACE {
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
/// Visibility of the Space with this account identity, if its row exists.
fn visibility(store: &Store<'_, '_>, global: &[u8]) -> Option<i64> {
    store
        .db
        .query_row(
            "SELECT visibility FROM spaces WHERE local_id=?",
            [local_of(store, global).as_str()],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
}
/// (pending tombstone, hidden, deleted) of a Space cursor.
fn space_cursor(store: &Store<'_, '_>, identity: &[u8]) -> (bool, bool, bool) {
    store
        .db
        .query_row(
            "SELECT pending_tombstone<>0,hidden<>0,deleted_at_ms IS NOT NULL FROM entity_cursors WHERE kind=2 AND identity=?",
            [identity],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
}
/// Remote window-retreat effects (kind 5) recorded on this replica.
fn hide_effects(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row("SELECT count(*) FROM host_effects WHERE kind=5", [], |r| {
            r.get(0)
        })
        .unwrap()
}
/// The service row of a Space or Profile identity: (deleted, version, ID).
fn service_row(
    server: &Service,
    kind: phi_core::projection::Kind,
    identity: &[u8],
) -> (bool, u64, String) {
    let tag = phi_core::sync::prepared::EntityKey {
        kind,
        identity: identity.to_vec(),
    }
    .tag()
    .unwrap();
    let row = &server.rows[&tag];
    (row.deleted, row.version, row.id.clone())
}
/// Local Space deletion with a present, non-importing window target.
fn delete_local(
    store: &mut Store<'_, '_>,
    ops: &mut Operations,
    local: LocalSpaceId,
) -> crate::data::space_deletion::local::Decision {
    use crate::data::space_deletion::local::Start;
    let Start::Review(review) = store
        .request_local_space_deletion(store.token(), ops.next(), local.clone(), 0)
        .unwrap()
    else {
        panic!("space delete review")
    };
    store
        .finish_local_space_deletion_review(
            review,
            SpaceObservation::Present {
                local,
                importing: false,
            },
            0,
        )
        .unwrap()
}
fn delete_local_hidden(store: &mut Store<'_, '_>, ops: &mut Operations, global: &[u8]) {
    use crate::data::space_deletion::local::Decision as Local;
    let local = local_of(store, global);
    let decision = delete_local(store, ops, local);
    let Local::Dispatch(a) = decision else {
        panic!("local space delete {decision:?}")
    };
    store
        .finish_local_space_deletion(a, Hide::Hidden, 0, date())
        .unwrap();
}
/// Explicitly witnesses that an intentional wait is not the strict fixed
/// point: the harness quiescence predicate refuses this replica.
fn assert_not_quiescent(store: &Store<'_, '_>, ctx: &str) {
    let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        replica::assert_durably_quiescent(store, &format!("EXPECTED non-quiescence, {ctx}"), &[])
    }))
    .is_err();
    assert!(refused, "{ctx}: a deferred deletion must not be quiescent");
}
/// Prepares a fresh replica fixture as the other replica witnesses do.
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

/// How the replica holding the deferral is interrupted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Restart {
    /// No interruption (cell 2).
    None,
    /// Close and reopen the Store while the deferral is in force.
    Reopen,
    /// Real process exit at the COMMIT of the page (Space) or of the deferral
    /// decision (Profile): nothing of that transaction is durable.
    ExitUncommitted,
    /// Real process exit right after that COMMIT.
    ExitCommitted,
}
impl Restart {
    fn phase(self) -> &'static str {
        match self {
            Self::ExitUncommitted => "uncommitted",
            Self::ExitCommitted => "committed",
            _ => unreachable!(),
        }
    }
    pub(super) fn exits(self) -> bool {
        matches!(self, Self::ExitUncommitted | Self::ExitCommitted)
    }
}

// ---- Service rows across a real process exit -------------------------------

/// Writes the service rows so a child process can answer the same pull
/// (the synthetic service is a pure function of its rows and the request).
fn save_rows(server: &Service, path: &Path) {
    let mut out = String::new();
    for r in server.rows.values() {
        let specifics: String = r.specifics.iter().map(|b| format!("{b:02x}")).collect();
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            r.id,
            r.tag,
            r.version,
            r.kind.name(),
            u8::from(r.deleted),
            specifics
        ));
    }
    fs::write(path, out).unwrap();
}
fn load_rows(path: &Path) -> Service {
    use commits::Kind;
    // The row type is private to the harness; every field is public, so each
    // row is a mutated clone of a template row.
    let mut server = Service::default();
    server.seed(Kind::Space, &bookmark_tests::space());
    let template = server.rows.values().next().unwrap().clone();
    server.rows.clear();
    for line in fs::read_to_string(path).unwrap().lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let mut row = template.clone();
        row.id = f[0].to_string();
        row.tag = f[1].to_string();
        row.version = f[2].parse().unwrap();
        row.kind = [
            Kind::Settings,
            Kind::Space,
            Kind::Bookmark,
            Kind::Pin,
            Kind::UrlRule,
            Kind::Profile,
        ]
        .into_iter()
        .find(|k| k.name() == f[3])
        .unwrap();
        row.deleted = f[4] == "1";
        row.specifics = (0..f[5].len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&f[5][i..i + 2], 16).unwrap())
            .collect();
        server.rows.insert(row.tag.clone(), row);
    }
    server
}

/// Child process of the real-exit witnesses (inert without its environment).
/// `pull`: drain a pull (the page that delivers the default Space tombstone,
/// or held Pin input under a pending choice).
/// `profile`: drain an empty pull, then review the remote Profile deletion
/// with a running Agent, which commits the Deferred decision.
/// `uncommitted` exits inside that page or decision COMMIT (exit code 91);
/// `committed` exits right after it (exit code 92).
#[test]
fn cov2_deferral_exit_child() {
    let Ok(dir) = std::env::var("PHI_COV2_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    let phase = std::env::var("PHI_COV2_PHASE").unwrap();
    let what = std::env::var("PHI_COV2_WHAT").unwrap();
    let key: u8 = std::env::var("PHI_COV2_KEY").unwrap().parse().unwrap();
    let limit: usize = std::env::var("PHI_COV2_LIMIT").unwrap().parse().unwrap();
    let server = load_rows(&dir.join("cov2-rows"));
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut lock = locking::AccountLock::acquire(&dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let path = dir.join("data.sqlite");
    let mut store = Store::open(&mut control, &path).unwrap();
    let private = DevicePrivateKey::from_bytes(&[key; 32]).unwrap();
    let proof = fresh(&mut store, &private);
    let h = replica::begin_observed(&mut store, &private, &proof);
    let exit = || -> bool { std::process::exit(91) };
    let digest = || {
        verification::scan(&path, &snapshot::Control::default(), |_| {})
            .unwrap()
            .digest()
            .to_vec()
    };
    if what == "pull" {
        let a = store.issue_sync_pull(store.token(), &h).unwrap();
        let body = server.pull(a.body(), limit);
        fs::write(dir.join("cov2-before.digest"), digest()).unwrap();
        if phase == "uncommitted" {
            store.db.commit_hook(Some(exit)).unwrap();
        }
        let progress = store
            .finish_sync_pull(
                a,
                HttpResponse {
                    headers: &[],
                    received: ReceivedAt {
                        wall_ms: 1000,
                        monotonic_ms: store.sync_session.observed_time(),
                    },
                    status: 200,
                    body: &body,
                },
                &private,
            )
            .unwrap();
        if matches!(progress, sync::Progress::More) {
            replica::pull_remaining(&mut store, &h, &private, &server, limit);
        }
        std::process::exit(92);
    }
    assert_eq!(what, "profile");
    replica::pull_remaining(&mut store, &h, &private, &server, limit);
    let review = store
        .begin_sync_profile_deletion(
            store.token(),
            &h,
            OperationId::from_bytes([233; 16]),
            ProfileUuid::new(ORDINARY_UUID.into()).unwrap(),
            0,
        )
        .unwrap();
    let observed = ProfileObservation::Present {
        local: review.local().clone(),
        incarnation: replica::NATIVE_INCARNATION,
        blockers: NativeBlockers {
            running_agent: true,
            ..Default::default()
        },
    };
    fs::write(dir.join("cov2-before.digest"), digest()).unwrap();
    if phase == "uncommitted" {
        store.db.commit_hook(Some(exit)).unwrap();
    }
    let work = store
        .finish_sync_profile_deletion_review(review, observed, 0, 5_000_000)
        .unwrap();
    assert!(matches!(work, remote::Work::Deferred(_)), "{work:?}");
    std::process::exit(92);
}
/// Runs the child for `restart` and checks its exit and, when uncommitted,
/// that the Store is byte-identical to the child's pre-COMMIT state.
pub(super) fn run_child(
    f: &Fixture,
    server: &Service,
    restart: Restart,
    what: &str,
    key: u8,
    limit: usize,
) {
    save_rows(server, &f.dir.join("cov2-rows"));
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", CHILD, "--nocapture"])
        .env("PHI_COV2_DIR", &f.dir)
        .env("PHI_COV2_PHASE", restart.phase())
        .env("PHI_COV2_WHAT", what)
        .env("PHI_COV2_KEY", key.to_string())
        .env("PHI_COV2_LIMIT", limit.to_string())
        .output()
        .unwrap();
    let uncommitted = restart == Restart::ExitUncommitted;
    assert_eq!(
        child.status.code(),
        Some(if uncommitted { 91 } else { 92 }),
        "{what} {restart:?}\n{}\n{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    if uncommitted {
        assert_eq!(
            f.scan().digest().as_slice(),
            fs::read(f.dir.join("cov2-before.digest")).unwrap(),
            "{what}: an exit inside COMMIT leaves the Store unchanged"
        );
    }
}

// ---- Cell 2 and the Space part of cell 3 ------------------------------------

/// The last-default rule on the remote-arrival path, optionally interrupted.
///
/// Rule (sync-design.md "Per-kind deletion policy", Space row): "Delete wins;
/// only the `default-space` identity parks indefinitely when hiding it would
/// remove the last live user Space. Ordinary remote Space deletion has no such
/// last-Space guard". "Durable Space window-retreat owner": "Core applies the
/// frozen default-only last-user-Space guard."
///
/// Schedule: A and B share `default-space` and X. A deletes `default-space`
/// locally while B concurrently deletes X locally. B receives the default
/// tombstone while `default-space` is its last live user Space: the hide is
/// `Deferred(LastDefault)` with no window effect, the Space stays visible and
/// the tombstone pending (not a fixed point), across rounds. A receives B's X
/// tombstone and hides X although it is A's last user Space (no guard for an
/// ordinary Space). A then creates Y; its arrival on B resolves the deferral,
/// the exact Hidden receipt completes, and both replicas settle strictly with
/// exactly A's one default tombstone on the service.
fn last_default_remote(limit: usize, restart: Restart) {
    let ctx = format!("limit={limit} restart={restart:?}");
    let fa = Fixture::new_replica("account", [191; 16]);
    let fb = Fixture::new_replica("account", [192; 16]);
    prepare(&fa);
    prepare(&fb);
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let ka = replica::initialize(&mut a, 201);
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    let kb;
    let x;
    let tombstone;
    {
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        kb = replica::initialize(&mut b, 202);
        let created = create_space(&mut a, &mut ops, "X", 1_000_010);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        x = global_of(&a, &created);
        let visible = |store: &Store<'_, '_>, who: &str| {
            assert_eq!(visibility(store, DEFAULT_SPACE), Some(0), "{ctx} {who}");
            assert_eq!(visibility(store, &x), Some(0), "{ctx} {who}");
        };
        visible(&a, "A");
        visible(&b, "B");

        // A deletes default-space (X remains, so the local guard allows it)
        // and publishes the tombstone.
        delete_local_hidden(&mut a, &mut ops, DEFAULT_SPACE);
        round(
            &mut a,
            &ka,
            &mut server,
            &mut ops,
            limit,
            &mut Host::at(3_000_000),
        );
        tombstone = service_row(&server, phi_core::projection::Kind::Space, DEFAULT_SPACE);
        assert!(tombstone.0, "{ctx}: A's default tombstone accepted");
        // B, unaware, deletes X (default-space remains, so this is allowed).
        delete_local_hidden(&mut b, &mut ops, &x);
        assert_ne!(visibility(&b, &x), Some(0), "{ctx}");

        if !restart.exits() {
            // B's round lands the tombstone and defers the hide.
            let mut peer = Host::at(4_000_000);
            round(&mut b, &kb, &mut server, &mut ops, limit, &mut peer);
            assert_eq!(
                peer.log,
                vec![Event::SpaceDeferred(
                    DEFAULT_SPACE.to_vec(),
                    Deferral::LastDefault
                )],
                "{ctx}"
            );
        }
        match restart {
            Restart::None => {
                return resolve(
                    &ctx,
                    limit,
                    restart,
                    &mut a,
                    &ka,
                    &mut b,
                    &kb,
                    &mut server,
                    &mut ops,
                    &x,
                    &tombstone,
                );
            }
            Restart::Reopen => {
                // Close and reopen the Store while the deferral is in force.
                let view = replica::projection(&b);
                drop(b);
                let mut b = Store::open(&mut cb, &fb.path).unwrap();
                assert!(replica::projection(&b) == view, "{ctx}: reopen changed B");
                return resolve(
                    &ctx,
                    limit,
                    restart,
                    &mut a,
                    &ka,
                    &mut b,
                    &kb,
                    &mut server,
                    &mut ops,
                    &x,
                    &tombstone,
                );
            }
            Restart::ExitUncommitted | Restart::ExitCommitted => {}
        }
    }
    // A real process exit: a child process lands the tombstone page and
    // exits inside or right after its COMMIT; then the Store is reopened.
    run_child(&fb, &server, restart, "pull", 202, limit);
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    resolve(
        &ctx,
        limit,
        restart,
        &mut a,
        &ka,
        &mut b,
        &kb,
        &mut server,
        &mut ops,
        &x,
        &tombstone,
    );
}

/// The shared remainder of [`last_default_remote`] after B (possibly
/// restarted) holds, or is about to land, the default tombstone.
#[allow(clippy::too_many_arguments)]
fn resolve(
    ctx: &str,
    limit: usize,
    restart: Restart,
    a: &mut Store<'_, '_>,
    ka: &DevicePrivateKey,
    b: &mut Store<'_, '_>,
    kb: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
    x: &[u8],
    tombstone: &(bool, u64, String),
) {
    {
        // Before the deferral is reviewed again: after an uncommitted exit the
        // tombstone is not durable; otherwise it is pending and the Space
        // visible.
        let landed = restart != Restart::ExitUncommitted;
        assert_eq!(
            space_cursor(b, DEFAULT_SPACE),
            (landed, false, false),
            "{ctx}: durable tombstone state"
        );
        assert_eq!(visibility(b, DEFAULT_SPACE), Some(0), "{ctx}");
        assert_eq!(hide_effects(b), 0, "{ctx}: no window effect");

        // The deferral is reconstructed from durable state on every round.
        let mut peer = Host::at(4_100_000);
        for n in 0..2 {
            peer.log.clear();
            peer.wall = 4_100_000 + n * 1000;
            round(b, kb, server, ops, limit, &mut peer);
            assert_eq!(
                peer.log,
                vec![Event::SpaceDeferred(
                    DEFAULT_SPACE.to_vec(),
                    Deferral::LastDefault
                )],
                "{ctx} round {n}"
            );
            assert_eq!(
                space_cursor(b, DEFAULT_SPACE),
                (true, false, false),
                "{ctx}"
            );
            assert_eq!(
                visibility(b, DEFAULT_SPACE),
                Some(0),
                "{ctx}: still visible"
            );
            assert_eq!(hide_effects(b), 0, "{ctx}: no window effect while deferred");
            assert_not_quiescent(b, ctx);
        }
        assert!(
            service_row(server, phi_core::projection::Kind::Space, x).0,
            "{ctx}: B's X tombstone published while the default hide is deferred"
        );

        // Negative edge: A hides X on arrival although X is A's last live user
        // Space; the guard is default-only.
        let mut origin = Host::at(4_500_000);
        round(a, ka, server, ops, limit, &mut origin);
        assert_eq!(origin.log, vec![Event::SpaceHidden(x.to_vec())], "{ctx}");
        assert_ne!(visibility(a, x), Some(0), "{ctx}");

        // A remote arrival resolves the deferral: A creates Y, B materializes
        // it and the reviewed hide now dispatches with an exact Hidden receipt.
        let y = create_space(a, ops, "Y", 4_600_000);
        round(a, ka, server, ops, limit, &mut origin);
        let y = global_of(a, &y);
        peer.log.clear();
        peer.wall = 4_700_000;
        round(b, kb, server, ops, limit, &mut peer);
        assert_eq!(
            peer.log,
            vec![Event::SpaceHidden(DEFAULT_SPACE.to_vec())],
            "{ctx}: the arrival resolves the deferral"
        );
        // Recorded finding (COV2-1, not a rule change): A's local deletion of
        // default-space handed the default-Space role to X ("On Hidden ... choose
        // the first nonpending user Space in native account order and publish
        // only a mapped successor", sync-design.md "Local Space deletion
        // owner"), while B concurrently deleted X. The account register
        // `PhiDefaultSpaceUuid` and both local role holders now name the deleted
        // X. "A missing target retains the local holder" and "No fallback creates
        // account intent" ("Default Space role owner"), so nobody re-points it,
        // and B keeps the register held behind its local stand-in, which the
        // strict fixed point counts as a held Setting value. The documented
        // owner of a new role is the explicit `SetDefaultSpace` command.
        assert_eq!(role(a), (x.to_vec(), false, x.to_vec()), "{ctx} A");
        assert_eq!(
            role(b),
            (x.to_vec(), true, x.to_vec()),
            "{ctx} B: held register"
        );
        assert_not_quiescent(b, ctx);
        let local_y = local_of(a, &y);
        let chosen = command(a, ops, Command::SetDefaultSpace(local_y), 4_800_000);
        assert!(matches!(chosen, Outcome::Changed(_)), "{ctx}: {chosen:?}");
        replica::settle(a, ka, b, kb, server, ops, limit);
        // Replicas of different Store lifetimes: checked one at a time.
        let settled = |store: &Store<'_, '_>, who: &str| {
            let (pending, _, deleted) = space_cursor(store, DEFAULT_SPACE);
            assert!(!pending && deleted, "{ctx} {who}: default deleted");
            assert!(
                visibility(store, DEFAULT_SPACE).is_none_or(|v| v != 0),
                "{ctx} {who}: default hidden"
            );
            assert!(space_cursor(store, x).2, "{ctx} {who}: X deleted");
            assert_eq!(visibility(store, &y), Some(0), "{ctx} {who}: Y visible");
        };
        settled(a, "A");
        settled(b, "B");
        assert_eq!(role(a), (y.clone(), false, y.clone()), "{ctx} A: role");
        assert_eq!(role(b), (y.clone(), false, y.clone()), "{ctx} B: role");
        assert_eq!(hide_effects(b), 1, "{ctx}: exactly one window effect on B");
        // Exactly A's tombstone: B's hide publishes no second deletion.
        assert_eq!(
            &service_row(server, phi_core::projection::Kind::Space, DEFAULT_SPACE),
            tombstone,
            "{ctx}: no duplicate or lost default tombstone"
        );
    }
}

/// Cell 2, remote-arrival path (see [`last_default_remote`]).
#[test]
fn cov2_last_default_space_hide_defers_until_a_remote_space_arrives() {
    for limit in [1, 25] {
        last_default_remote(limit, Restart::None);
    }
}

/// Cell 2, local-command path. Rule (sync-design.md "Local Space deletion
/// owner"): "Pending deletions are excluded when reserving the last user
/// Space"; the review returns `LastUserSpace` and writes nothing. Here B's only
/// live user Space is `default-space` (X has a pending remote tombstone that
/// B hid), so deleting it is refused without any effect; the arrival of Y
/// makes the same command dispatch, and the replicas settle strictly.
#[test]
fn cov2_last_user_space_local_deletion_is_refused_until_a_remote_space_arrives() {
    use crate::data::space_deletion::local::Decision as Local;
    for limit in [1, 25] {
        let ctx = format!("limit={limit}");
        let fa = Fixture::new_replica("account", [193; 16]);
        let fb = Fixture::new_replica("account", [194; 16]);
        prepare(&fa);
        prepare(&fb);
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let ka = replica::initialize(&mut a, 203);
        let kb = replica::initialize(&mut b, 204);
        let mut server = Service::default();
        server.seed_profile(&a);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        let mut ops = Operations::default();
        let x = create_space(&mut a, &mut ops, "X", 1_000_010);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        let x = global_of(&a, &x);
        // A deletes X; B hides it on arrival. B's last live user Space is now
        // default-space.
        delete_local_hidden(&mut a, &mut ops, &x);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        assert_ne!(visibility(&b, &x), Some(0), "{ctx}");
        let before = fb.scan();
        let default = local_of(&b, DEFAULT_SPACE);
        let decision = delete_local(&mut b, &mut ops, default);
        assert!(
            matches!(decision, Local::LastUserSpace),
            "{ctx}: {decision:?}"
        );
        assert_eq!(
            fb.scan(),
            before,
            "{ctx}: the refused review writes nothing"
        );
        // A remote arrival resolves it: the same deletion now dispatches.
        let y = create_space(&mut a, &mut ops, "Y", 2_000_000);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        let y = global_of(&a, &y);
        assert_eq!(visibility(&b, &y), Some(0), "{ctx}");
        delete_local_hidden(&mut b, &mut ops, DEFAULT_SPACE);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        for (store, who) in [(&a, "A"), (&b, "B")] {
            assert!(space_cursor(store, DEFAULT_SPACE).2, "{ctx} {who}");
            assert!(
                visibility(store, DEFAULT_SPACE).is_none_or(|v| v != 0),
                "{ctx} {who}"
            );
            assert_eq!(visibility(store, &y), Some(0), "{ctx} {who}");
        }
        // Y is now the last live user Space on both replicas: the local guard
        // applies to any last user Space, not only the default.
        let last = local_of(&a, &y);
        let decision = delete_local(&mut a, &mut ops, last);
        assert!(
            matches!(decision, Local::LastUserSpace),
            "{ctx}: {decision:?}"
        );
    }
}

/// Cell 3, Space part: restart during the replica-level `LastDefault`
/// deferral (see [`last_default_remote`]). The deferral itself writes nothing
/// (sync-design.md "Durable Space window-retreat owner": "Unavailable
/// observations grant no effect"); what must survive is the landed, pending
/// tombstone, from which every later review reconstructs the deferral. A real
/// exit inside the landing COMMIT leaves the Store unchanged and the next
/// round lands the tombstone again; an exit after it, or a reopen, keeps it.
/// Either way the arrival of Y completes the hide with one window effect and
/// no duplicate or lost tombstone.
#[test]
fn cov2_restart_during_last_default_space_deferral_reconstructs_and_completes() {
    for limit in [1, 25] {
        for restart in [
            Restart::Reopen,
            Restart::ExitUncommitted,
            Restart::ExitCommitted,
        ] {
            last_default_remote(limit, restart);
        }
    }
}

// ---- Profile part of cell 3 -------------------------------------------------

/// Profile cursor: (pending tombstone, deleted, claimed, first deferral,
/// version).
fn profile_cursor(store: &Store<'_, '_>) -> (bool, bool, bool, Option<i64>, i64) {
    store
        .db
        .query_row(
            "SELECT pending_tombstone<>0,deleted_at_ms IS NOT NULL,local_claim IS NOT NULL,first_deferred_at_ms,server_version FROM entity_cursors WHERE kind=6 AND identity=CAST(? AS BLOB)",
            [ORDINARY_UUID],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap()
}
fn profile_available(store: &Store<'_, '_>) -> bool {
    store
        .db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=? AND availability=0)",
            [ORDINARY],
            |r| r.get(0),
        )
        .unwrap()
}
/// Terminal kind-13 remote Profile deletion decisions on this replica.
fn decisions(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM lifecycle_journals WHERE kind=13",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
fn native_attempts(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT coalesce(sum(attempt_count),0) FROM host_effects WHERE kind=4",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
fn delete_profile(store: &mut Store<'_, '_>, ops: &mut Operations) {
    use crate::data::profile_deletion::{Start, Work};
    let operation = ops.next();
    let local = LocalProfileId::new(ORDINARY.into()).unwrap();
    let observed = || ProfileObservation::Present {
        local: LocalProfileId::new(ORDINARY.into()).unwrap(),
        incarnation: replica::NATIVE_INCARNATION,
        blockers: NativeBlockers::default(),
    };
    let Start::Review(review) = store
        .request_local_profile_deletion(store.token(), operation, &local, 0)
        .unwrap()
    else {
        panic!("profile delete review")
    };
    store
        .finish_profile_deletion_review(review, observed(), 0)
        .unwrap();
    let Work::Observe(check) = store
        .issue_profile_deletion(store.token(), operation, 0)
        .unwrap()
    else {
        panic!("profile delete check")
    };
    let a = store
        .finish_profile_deletion_check(check, observed(), 0)
        .unwrap();
    store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 3_000_100)
        .unwrap();
}

/// Cell 3, Profile part: restart during a deferred remote Profile deletion.
///
/// Rule (sync-design.md "Per-kind deletion policy", Profile row): "running
/// import/agent/deletion work defers"; "Remote review ...": "Deferred and
/// Protected commit terminal kind-13 decisions with zero kind-4 native
/// attempts"; data_profile_remote_deletion.rs: newer live evidence "preserves
/// defer time".
///
/// A deletes the Profile; B lands the tombstone, then a child process reviews
/// it with a running Agent and exits inside (nothing durable) or right after
/// the Deferred decision COMMIT (decision and first deferral time durable).
/// After reopen the deferral is reconstructed exactly: the tombstone stays
/// pending, the Profile available, zero native attempts, and the recorded
/// first deferral time is kept by later reviews and by an in-process reopen.
/// When the Agent stops, one dispatch deletes the Profile and both replicas
/// settle strictly on A's single tombstone.
#[test]
fn cov2_restart_during_deferred_remote_profile_deletion_reconstructs_and_completes() {
    for limit in [1, 25] {
        for restart in [Restart::ExitUncommitted, Restart::ExitCommitted] {
            let ctx = format!("limit={limit} restart={restart:?}");
            let fa = Fixture::new_replica("account", [195; 16]);
            let fb = Fixture::new_replica("account", [196; 16]);
            prepare(&fa);
            prepare(&fb);
            let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
            let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
            let mut a = Store::open(&mut ca, &fa.path).unwrap();
            let ka = replica::initialize(&mut a, 205);
            seed_ordinary(&mut a);
            let mut server = Service::default();
            server.seed_profile(&a);
            server.seed(
                commits::Kind::Profile,
                &metadata_tests::profile(ORDINARY_UUID, "Work", 100),
            );
            let mut ops = Operations::default();
            let kind = phi_core::projection::Kind::Profile;
            let kb;
            let tombstone;
            {
                let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
                let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
                let mut b = Store::open(&mut cb, &fb.path).unwrap();
                kb = replica::initialize(&mut b, 206);
                seed_ordinary(&mut b);
                replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
                assert!(profile_available(&a) && profile_available(&b), "{ctx}");

                delete_profile(&mut a, &mut ops);
                round(
                    &mut a,
                    &ka,
                    &mut server,
                    &mut ops,
                    limit,
                    &mut Host::at(3_000_000),
                );
                tombstone = service_row(&server, kind, ORDINARY_UUID.as_bytes());
                assert!(tombstone.0, "{ctx}: A's tombstone accepted");
                // B lands the tombstone (pull only; no review yet).
                drop(replica::pull(&mut b, &kb, &server, limit));
                let landed = profile_cursor(&b);
                assert_eq!(
                    (landed.0, landed.1, landed.2, landed.3),
                    (true, false, true, None),
                    "{ctx}: pending, claimed, never deferred"
                );
                assert_eq!(decisions(&b), 0, "{ctx}");
            }
            run_child(&fb, &server, restart, "profile", 206, limit);
            let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
            let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
            let mut b = Store::open(&mut cb, &fb.path).unwrap();
            let committed = restart == Restart::ExitCommitted;
            let first = committed.then_some(5_000_000);
            let c = profile_cursor(&b);
            assert_eq!(
                (c.0, c.1, c.2, c.3),
                (true, false, true, first),
                "{ctx}: reconstructed deferral state"
            );
            assert_eq!(decisions(&b), i64::from(committed), "{ctx}");
            assert_eq!(native_attempts(&b), 0, "{ctx}: zero native attempts");
            assert!(profile_available(&b), "{ctx}: Profile stays available");
            assert_not_quiescent(&b, &ctx);

            // Later reviews keep deferring and keep the first deferral time.
            let mut peer = Host::at(6_000_000);
            peer.blockers.running_agent = true;
            round(&mut b, &kb, &mut server, &mut ops, limit, &mut peer);
            assert_eq!(peer.log, vec![Event::ProfileDeferred], "{ctx}");
            let first = first.or(Some(6_000_000));
            assert_eq!(profile_cursor(&b).3, first, "{ctx}: first deferral kept");
            // The first deferral is the one decision: a later deferral that
            // changes nothing commits none (2026-11-17).
            assert_eq!(decisions(&b), 1, "{ctx}");
            // An in-process reopen while deferred changes nothing.
            let view = replica::projection(&b);
            let cursor = profile_cursor(&b);
            drop(b);
            let mut b = Store::open(&mut cb, &fb.path).unwrap();
            assert!(replica::projection(&b) == view, "{ctx}: reopen changed B");
            assert_eq!(profile_cursor(&b), cursor, "{ctx}");
            assert_eq!(native_attempts(&b), 0, "{ctx}");
            assert_eq!(
                service_row(&server, kind, ORDINARY_UUID.as_bytes()),
                tombstone,
                "{ctx}: B publishes nothing for the Profile while deferred"
            );

            // The Agent stops: one dispatch completes the deletion.
            peer.log.clear();
            peer.blockers = NativeBlockers::default();
            peer.wall = 6_100_000;
            round(&mut b, &kb, &mut server, &mut ops, limit, &mut peer);
            assert_eq!(peer.log, vec![Event::ProfileDeleted], "{ctx}");
            assert_eq!(native_attempts(&b), 1, "{ctx}: exactly one dispatch");
            replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
            assert_eq!(
                service_row(&server, kind, ORDINARY_UUID.as_bytes()),
                tombstone,
                "{ctx}: no duplicate or lost Profile tombstone"
            );
            for (store, who) in [(&a, "A"), (&b, "B")] {
                let c = profile_cursor(store);
                assert!(c.1 && !c.0 && !c.2, "{ctx} {who}: terminal deletion {c:?}");
                assert_eq!(c.4 as u64, tombstone.1, "{ctx} {who}");
                assert!(!profile_available(store), "{ctx} {who}");
            }
        }
    }
}

/// The default-Space role: (account register value, register held behind a
/// local stand-in, local role holder).
fn role(store: &Store<'_, '_>) -> (Vec<u8>, bool, Vec<u8>) {
    store
        .db
        .query_row(
            "SELECT CAST(v.text_value AS BLOB),v.held_remote IS NOT NULL,d.default_space_uuid FROM setting_values v,data_settings d WHERE v.key='PhiDefaultSpaceUuid'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
}
