//! M4 acceptance coverage cell COV-2: deferred, protected and refused native
//! outcomes of remote deletion through independent replicas and the
//! synthetic service (docs/sync-design.md "Profile deletion is a durable
//! saga" and "Remote review is bound to a currently drained authorized
//! round"; "Durable Space window-retreat owner").
//!
//! The shared harness host reports every native target present, unblocked and
//! Deleted/Hidden. These witnesses drive the same Store calls with a
//! configurable synthetic host on the peer, assert each intentional wait
//! explicitly, then resolve it and finish at the strict replica fixed point.
use super::replica_harness::{self as replica, Operations, Service};
use super::*;
use crate::data::profile_deletion::{NativeBlockers, Observation as ProfileObservation, remote};
use crate::data::space_deletion::{
    Decision, Deferral, Observation as SpaceObservation, Outcome as Hide,
};
use crate::data::sync::publish::{self, Preparation};
use phi_core::sync::profile_deletion::{DEFER_LIMIT_MS, NATIVE_REFUSAL_LIMIT, NativeResult};
use phi_core::{ids::LocalProfileId, wire::commits};

const ORDINARY: &str = "Ordinary";
const ORDINARY_UUID: &str = "ordinary";

/// What the synthetic peer host did after a drained pull.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    /// A remote Space hide review deferred (`true`: Importing).
    SpaceDeferred(bool),
    SpaceHidden,
    ProfileDeferred,
    ProfileProtected,
    ProfileCompleted,
    /// A first native dispatch answered with this result.
    Native(NativeResult),
    /// An exact receipt lookup of an Unknown dispatch answered with this result.
    Lookup(NativeResult),
}

/// Synthetic host observation and native answers for one replica.
#[derive(Default)]
struct Host {
    /// Native blockers reported for every observed Profile.
    blockers: NativeBlockers,
    /// Native results answered to dispatches and lookups, in order; an empty
    /// queue answers Deleted.
    answers: std::collections::VecDeque<NativeResult>,
    /// Import lock reported for every observed Space window target.
    space_importing: bool,
    /// Wall clock of review observations and native receipts.
    wall: i64,
    /// Exact Unknown native deletions awaiting a receipt lookup.
    unknown: Vec<OperationId>,
    log: Vec<Event>,
}
impl Host {
    fn at(wall: i64) -> Self {
        Self {
            wall,
            ..Default::default()
        }
    }
    fn answer(&mut self) -> NativeResult {
        self.answers.pop_front().unwrap_or(NativeResult::Deleted)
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

/// The harness `host_after_pull`, with this replica's synthetic host answers
/// instead of "present, unblocked, Hidden/Deleted". Returns how many effects
/// or decisions changed the store (the round then publishes from a fresh
/// round, as the harness does after a native effect).
fn host_after_pull(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    ops: &mut Operations,
    host: &mut Host,
) -> usize {
    use crate::data::profile_deletion::Work as Native;
    use crate::data::sync::metadata::names;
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
        let space = phi_core::ids::SpaceUuid::from_utf8(&identity).unwrap();
        let review = store
            .begin_sync_space_hide(store.token(), h, ops.next(), space, 0)
            .unwrap();
        let observed = SpaceObservation::Present {
            local: review.local().clone(),
            importing: host.space_importing,
        };
        match store
            .finish_sync_space_hide_review(review, observed, 0, host.wall)
            .unwrap()
        {
            Decision::Dispatch(a) => {
                store
                    .finish_sync_space_hide(a, Hide::Hidden, 0, host.wall)
                    .unwrap();
                host.log.push(Event::SpaceHidden);
                done += 1;
            }
            Decision::Deferred(d) => host
                .log
                .push(Event::SpaceDeferred(matches!(d, Deferral::Importing))),
        }
    }
    for identity in identities(
        store,
        "SELECT identity FROM entity_cursors WHERE kind=6 AND pending_inbound IS NOT NULL AND local_claim IS NOT NULL AND pending_tombstone=0 ORDER BY identity",
    ) {
        let profile = phi_core::ids::ProfileUuid::from_utf8(&identity).unwrap();
        let operation = ops.next();
        let effect = store
            .prepare_sync_profile_name(store.token(), h, operation, profile)
            .unwrap();
        let a = store
            .issue_sync_profile_name(store.token(), h, operation)
            .unwrap();
        store
            .finish_sync_profile_name(
                a,
                names::Outcome::Applied {
                    local: effect.request.local.clone(),
                    name: effect.request.name.clone(),
                },
            )
            .unwrap();
        done += 1;
    }
    // Restart/lookup path: an Unknown native result only obtains the exact
    // receipt lookup, never a second dispatch.
    for operation in std::mem::take(&mut host.unknown) {
        let Native::Lookup(a) = store
            .issue_profile_deletion(store.token(), operation, 0)
            .unwrap()
        else {
            panic!("an Unknown remote Profile deletion must be lookup-only")
        };
        let answer = host.answer();
        store
            .finish_profile_deletion_at(a, answer, 0, host.wall)
            .unwrap();
        host.log.push(Event::Lookup(answer));
        if answer == NativeResult::Unknown {
            host.unknown.push(operation);
        } else {
            done += 1;
        }
    }
    if done > 0 {
        // A terminal receipt changed the native inventory: review afresh.
        return done;
    }
    for identity in identities(
        store,
        "SELECT identity FROM entity_cursors WHERE kind=6 AND pending_tombstone<>0 AND local_claim IS NOT NULL ORDER BY identity",
    ) {
        let profile = phi_core::ids::ProfileUuid::from_utf8(&identity).unwrap();
        if !host.unknown.is_empty() {
            // The exact Unknown dispatch is outstanding: no fresh review.
            continue;
        }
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
                let operation = a.request().operation;
                let answer = host.answer();
                store
                    .finish_profile_deletion_at(a, answer, 0, host.wall)
                    .unwrap();
                host.log.push(Event::Native(answer));
                if answer == NativeResult::Unknown {
                    host.unknown.push(operation);
                }
                // Any dispatch withdrew the Profile from the inventory this
                // round observed (publication there is MappingPaused).
                done += 1;
            }
            remote::Work::Completed(_) => {
                host.log.push(Event::ProfileCompleted);
                done += 1;
            }
            remote::Work::Deferred(_) => host.log.push(Event::ProfileDeferred),
            remote::Work::Protected(_) => {
                host.log.push(Event::ProfileProtected);
                done += 1;
            }
        }
    }
    done
}

/// The harness `round` with [`host_after_pull`] above: drain the pull, run the
/// host steps, then publish until the replica reports no change.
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
/// As `every_kind::seed_ordinary`: a second mapped Profile at rest.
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
/// As `every_kind::delete_profile`: the deleter's local Profile deletion with
/// an unblocked native observation and an exact Deleted receipt.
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
/// As `every_kind::create_space`: a user Space in the Default Profile.
/// Returns its local ID.
fn create_space(store: &mut Store<'_, '_>, ops: &mut Operations) -> String {
    let outcome = command(
        store,
        ops,
        Command::CreateSpace(phi_core::commands::CreateSpace {
            profile: LocalProfileId::new("Default".into()).unwrap(),
            name: "cov space".into(),
            color_hex: "#123".into(),
            icon_name: "work".into(),
            root_title: "Bookmarks".into(),
            after: None,
        }),
        1_000_060,
    );
    let Outcome::SpaceCreated { id, .. } = outcome else {
        panic!("space create {outcome:?}")
    };
    id.as_str().to_string()
}
fn space_identity(store: &Store<'_, '_>, local: &str) -> Vec<u8> {
    store
        .db
        .query_row(
            "SELECT global_uuid FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=?",
            [local],
            |r| r.get(0),
        )
        .unwrap()
}
/// Local name and visibility of the Space with this global identity.
fn space_state(store: &Store<'_, '_>, identity: &[u8]) -> Option<(String, i64)> {
    store
        .db
        .query_row(
            "SELECT s.name,s.visibility FROM spaces s WHERE s.local_id IN(SELECT local_claim FROM entity_cursors WHERE kind=2 AND identity=?1 UNION SELECT local_ref_id FROM space_mappings WHERE global_uuid=?1)",
            [identity],
            |r| Ok((r.get(0)?, r.get(1)?)),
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
/// As `every_kind::delete_space`: local deletion of a mapped user Space.
fn delete_space(store: &mut Store<'_, '_>, ops: &mut Operations, identity: &[u8]) {
    use crate::data::space_deletion::local::{Decision, Start};
    let local: String = store
        .db
        .query_row(
            "SELECT local_ref_id FROM space_mappings WHERE local_ref_kind=1 AND global_uuid=?",
            [identity],
            |r| r.get(0),
        )
        .unwrap();
    let local = phi_core::ids::LocalSpaceId::new(local).unwrap();
    let Start::Review(review) = store
        .request_local_space_deletion(store.token(), ops.next(), local.clone(), 0)
        .unwrap()
    else {
        panic!("space delete review")
    };
    let decision = store
        .finish_local_space_deletion_review(
            review,
            SpaceObservation::Present {
                local,
                importing: false,
            },
            0,
        )
        .unwrap();
    let Decision::Dispatch(a) = decision else {
        panic!("space delete {decision:?}")
    };
    store
        .finish_local_space_deletion(a, Hide::Hidden, 0, date())
        .unwrap();
}
/// Display name and availability of the seeded Profile, if its row exists.
fn profile_state(store: &Store<'_, '_>) -> Option<(Option<String>, i64)> {
    store
        .db
        .query_row(
            "SELECT display_name,availability FROM profiles WHERE local_id=?",
            [ORDINARY],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .unwrap()
}
/// The seeded Profile's cursor.
#[derive(Debug)]
struct ProfileCursor {
    version: i64,
    pending_tombstone: bool,
    deleted: bool,
    refusals: i64,
    first_deferred: Option<i64>,
    server_payload: bool,
    claimed: bool,
}
fn profile_cursor(store: &Store<'_, '_>) -> ProfileCursor {
    store
        .db
        .query_row(
            "SELECT server_version,pending_tombstone<>0,deleted_at_ms IS NOT NULL,defer_count,first_deferred_at_ms,server_payload IS NOT NULL,local_claim IS NOT NULL FROM entity_cursors WHERE kind=6 AND identity=CAST(? AS BLOB)",
            [ORDINARY_UUID],
            |r| {
                Ok(ProfileCursor {
                    version: r.get(0)?,
                    pending_tombstone: r.get(1)?,
                    deleted: r.get(2)?,
                    refusals: r.get(3)?,
                    first_deferred: r.get(4)?,
                    server_payload: r.get(5)?,
                    claimed: r.get(6)?,
                })
            },
        )
        .unwrap()
}
/// Native attempts of kind-4 Profile deletion effects (a Deferred or
/// Protected decision keeps its receipt row with zero attempts).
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
/// Profile deletion journals (kind 13) on this replica.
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
/// The service row of the seeded Profile: (deleted, version, server ID).
fn service_profile(server: &Service) -> (bool, u64, String) {
    let tag = phi_core::sync::prepared::EntityKey {
        kind: phi_core::projection::Kind::Profile,
        identity: ORDINARY_UUID.as_bytes().to_vec(),
    }
    .tag()
    .unwrap();
    let row = &server.rows[&tag];
    (row.deleted, row.version, row.id.clone())
}
/// Explicitly witnesses that an intentional wait is not the strict fixed
/// point: the harness quiescence predicate refuses this replica.
fn assert_not_quiescent(store: &Store<'_, '_>, ctx: &str) {
    let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        replica::assert_durably_quiescent(store, &format!("EXPECTED non-quiescence, {ctx}"), &[])
    }))
    .is_err();
    assert!(
        refused,
        "{ctx}: a pending remote deletion must not be quiescent"
    );
}

/// Whether the seeded Profile's global identity is mapped to a local Profile.
fn mapped(store: &Store<'_, '_>) -> bool {
    store
        .db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM profile_mappings WHERE global_uuid=CAST(? AS BLOB))",
            [ORDINARY_UUID],
            |r| r.get(0),
        )
        .unwrap()
}
/// The host's native Profile enumeration, as the harness reports it.
fn native(store: &Store<'_, '_>) -> Vec<NativeProfile> {
    store
        .db
        .prepare("SELECT local_id,CASE WHEN local_id='Default' THEN 'Local' ELSE coalesce(display_name,'Local') END FROM profiles WHERE availability=0 ORDER BY local_id")
        .unwrap()
        .query_map([], |r| {
            Ok(NativeProfile {
                id: LocalProfileId::new(r.get(0)?).unwrap(),
                name: r.get(1)?, device_only: false
            })
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
/// Runtime discovery on the deleter after the versioned undelete, as COV-1
/// drives it (data_sync_profiles.rs and the claim, native creation and
/// completion owners): an idle drained round, fresh native inventory, a
/// synthetic key registry (Default plus a freshly sealed `ordinary`
/// envelope; the key service is not modeled by `Service`), name comparison,
/// claim reservation, child key read, native creation of a NEW local identity
/// (the deleted basename stays reserved) and atomic mapping completion.
fn rediscover(store: &mut Store<'_, '_>, private: &DevicePrivateKey, ops: &mut Operations) {
    use base64::Engine;
    use phi_core::sync::profiles::Target;
    use sync::profiles::Work;
    use sync::profiles::claims::{completion, native as created};
    const RECREATED: &str = "Recreated";
    let proof = fresh(store, private);
    let ark = store
        .open_authorized_ark(store.token(), &proof, private)
        .unwrap();
    let registry: Vec<(String, Vec<u8>)> = [
        (metadata_tests::mapped(store).0, "Default", Some(true)),
        (ORDINARY_UUID.to_string(), "Work", None),
    ]
    .into_iter()
    .map(|(id, name, default)| {
        let envelope = profiles::seal(
            &SymmetricKey::from_bytes(&[72; 32]).unwrap(),
            name,
            default,
            &ark,
        )
        .unwrap();
        (id, envelope)
    })
    .collect();
    let envelope = |id: &str| registry.iter().find(|(i, _)| i == id).unwrap().1.clone();
    let list = serde_json::to_vec(
        &registry
            .iter()
            .map(|(id, _)| serde_json::json!({"profile_uuid":id}))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let a = store
        .begin_profile_discovery(store.token(), current_domain(store), &proof, private, 0)
        .unwrap();
    let h = a.handle().clone();
    let a = store
        .finish_profile_discovery_inventory(a, InventoryResult::Observed(native(store)), 0)
        .unwrap();
    store
        .finish_profile_discovery_list(a, 200, &list, 0)
        .unwrap();
    let claim = loop {
        match store.next_profile_discovery(store.token(), &h, 0).unwrap() {
            Work::Read(a) => {
                let id = a.profile().as_str().to_string();
                let body = serde_json::to_vec(&serde_json::json!({"profile_uuid":id,"profile_key_envelope":base64::engine::general_purpose::STANDARD.encode(envelope(&id))})).unwrap();
                store
                    .finish_profile_discovery_key(a, 200, &body, private, 0)
                    .unwrap();
            }
            Work::Compare(a) => {
                assert_eq!(a.name(), "Work");
                let flags: Vec<bool> = a.locals().iter().map(|l| l.name == "Work").collect();
                break store
                    .finish_profile_discovery_names(
                        a,
                        &flags,
                        InventoryResult::Observed(native(store)),
                        0,
                    )
                    .unwrap();
            }
            Work::Wait(w) => panic!("discovery waits before claim: {w:?}"),
            Work::Done => panic!("discovery finished without a claim"),
        }
    };
    assert_eq!(claim.profile().as_str(), ORDINARY_UUID);
    assert!(
        matches!(claim.target(), Target::Create),
        "{:?}",
        claim.target()
    );
    let op = ops.next();
    let reserved = store.reserve_profile_claim(claim, op, 0).unwrap();
    let a = store
        .issue_key_read(store.token(), reserved.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(
            a,
            key_effects::ReadResult::Envelope(&envelope(ORDINARY_UUID)),
            private,
        )
        .unwrap();
    let local = LocalProfileId::new(RECREATED.into()).unwrap();
    let a = store
        .issue_profile_claim_names(&h, op, "Profile", private, 0)
        .unwrap();
    let flags = vec![false; a.candidates().len()];
    let effect = store
        .finish_profile_claim_names(
            a,
            pairing::native_profiles::Names {
                native: native(store),
                unavailable: flags,
            },
            private,
            0,
        )
        .unwrap();
    assert_eq!(effect.name.as_deref(), Some("Work"));
    let a = store
        .issue_profile_claim_create(&h, op, private, 0)
        .unwrap();
    let outcome = store
        .finish_profile_claim_create(a, created::Outcome::Created(local.clone()))
        .unwrap();
    assert_eq!(outcome.local.as_ref(), Some(&local));
    let mut inventory = native(store);
    inventory.push(NativeProfile {
        id: local,
        name: "Work".into(),
        device_only: false,
    });
    inventory.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
    let completion::Work::Observe(a) = store
        .issue_profile_claim_completion(store.token(), &h, op, private, 0)
        .unwrap()
    else {
        panic!("claim completion")
    };
    store
        .finish_profile_claim_completion(a, InventoryResult::Observed(inventory), private, 0)
        .unwrap();
    assert!(matches!(
        store.next_profile_discovery(store.token(), &h, 0).unwrap(),
        Work::Done
    ));
    assert!(mapped(store), "the deleter maps a new local identity");
}

/// Two fresh replicas sharing one synthetic service, both with the mapped
/// `Ordinary` Profile (whose account entity the service carries) and strictly
/// settled. Binds stores `$a`, `$b`, keys `$ka`, `$kb`, `$server`, `$ops`.
macro_rules! two_replicas {
    ($a:ident, $b:ident, $ka:ident, $kb:ident, $server:ident, $ops:ident, $limit:expr, $base:expr) => {
        let fa = Fixture::new_replica("account", [$base; 16]);
        let fb = Fixture::new_replica("account", [$base + 1; 16]);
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
        let mut $a = Store::open(&mut ca, &fa.path).unwrap();
        let mut $b = Store::open(&mut cb, &fb.path).unwrap();
        let $ka = replica::initialize(&mut $a, $base + 50);
        let $kb = replica::initialize(&mut $b, $base + 51);
        seed_ordinary(&mut $a);
        seed_ordinary(&mut $b);
        let mut $server = Service::default();
        $server.seed_profile(&$a);
        $server.seed(
            commits::Kind::Profile,
            &metadata_tests::profile(ORDINARY_UUID, "Work", 100),
        );
        let mut $ops = Operations::default();
        replica::settle(
            &mut $a,
            &$ka,
            &mut $b,
            &$kb,
            &mut $server,
            &mut $ops,
            $limit,
        );
        for st in [&$a, &$b] {
            assert_eq!(profile_state(st), Some((Some("Work".into()), 0)));
        }
    };
}

/// The deleter deletes `Ordinary` locally and publishes its tombstone.
fn publish_deletion(
    a: &mut Store<'_, '_>,
    ka: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
    limit: usize,
) -> (bool, u64, String) {
    delete_profile(a, ops);
    let mut host = Host::at(3_000_000);
    round(a, ka, server, ops, limit, &mut host);
    assert!(host.log.is_empty());
    let tombstone = service_profile(server);
    assert!(tombstone.0, "the deleter's tombstone is accepted");
    assert_eq!(
        profile_state(a),
        None,
        "the deleter's Profile is gone locally"
    );
    tombstone
}

/// The Profile is gone on every replica and the account entity is the
/// deleter's tombstone.
fn assert_gone_everywhere(
    stores: [&Store<'_, '_>; 2],
    server: &Service,
    tombstone: &(bool, u64, String),
    ctx: &str,
) {
    assert_eq!(
        &service_profile(server),
        tombstone,
        "{ctx}: account tombstone"
    );
    for (i, st) in stores.into_iter().enumerate() {
        assert!(
            profile_state(st).is_none_or(|(_, availability)| availability != 0),
            "{ctx} replica {i}: Profile deleted locally"
        );
        let c = profile_cursor(st);
        assert!(
            c.deleted && !c.pending_tombstone && !c.claimed,
            "{ctx} replica {i}: terminal deletion {c:?}"
        );
        assert_eq!(c.version as u64, tombstone.1, "{ctx} replica {i}");
    }
}

/// sync-design.md "Remote review ...": "Deferred and Protected commit terminal
/// kind-13 decisions with zero kind-4 native attempts"; temporary blockers
/// (running Agent work, import) defer. The peer keeps its Profile available
/// and the tombstone pending (explicitly not a fixed point); once the blockers
/// clear, one exact Delete dispatch converges with the Profile gone everywhere.
#[test]
fn cov_remote_profile_temporary_blockers_defer_without_dispatch_then_delete_converges() {
    for limit in [1, 25] {
        for agent in [true, false] {
            let ctx = format!("limit={limit} agent={agent}");
            two_replicas!(a, b, ka, kb, server, ops, limit, 11);
            let tombstone = publish_deletion(&mut a, &ka, &mut server, &mut ops, limit);
            let mut peer = Host::at(4_000_000);
            peer.blockers = NativeBlockers {
                running_agent: agent,
                importing: !agent,
                ..Default::default()
            };
            for n in 0..2 {
                peer.wall = 4_000_000 + n * 1000;
                round(&mut b, &kb, &mut server, &mut ops, limit, &mut peer);
                assert_eq!(peer.log.last(), Some(&Event::ProfileDeferred), "{ctx}");
                assert_eq!(native_attempts(&b), 0, "{ctx}: zero native attempts");
                assert_eq!(
                    profile_state(&b),
                    Some((Some("Work".into()), 0)),
                    "{ctx}: the Profile stays local and available"
                );
                let c = profile_cursor(&b);
                assert_eq!(c.version as u64, tombstone.1, "{ctx}");
                assert!(
                    c.pending_tombstone && !c.deleted && c.claimed && c.refusals == 0,
                    "{ctx}: tombstone pending {c:?}"
                );
                assert_eq!(
                    c.first_deferred,
                    Some(4_000_000),
                    "{ctx}: first deferral kept"
                );
                assert_not_quiescent(&b, &ctx);
            }
            // The first deferral is the one decision: the second review
            // changes nothing and commits none (2026-11-17).
            assert_eq!(decisions(&b), 1, "{ctx}: one decision for the deferral");
            assert_eq!(service_profile(&server), tombstone, "{ctx}: no publication");
            peer.blockers = NativeBlockers::default();
            round(&mut b, &kb, &mut server, &mut ops, limit, &mut peer);
            assert_eq!(
                peer.log.last(),
                Some(&Event::Native(NativeResult::Deleted)),
                "{ctx}"
            );
            assert_eq!(native_attempts(&b), 1, "{ctx}: exactly one dispatch");
            replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
            assert_gone_everywhere([&a, &b], &server, &tombstone, &ctx);
        }
    }
}

/// After the peer protected the Profile: the decision cleared the server
/// payload but kept the tombstone's ID/version, the Profile stayed available,
/// and the strict settle publishes the versioned undelete and converges.
#[allow(clippy::too_many_arguments)]
fn assert_protection_converges(
    a: &mut Store<'_, '_>,
    ka: &DevicePrivateKey,
    b: &mut Store<'_, '_>,
    kb: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
    limit: usize,
    tombstone: &(bool, u64, String),
    ctx: &str,
) {
    assert_eq!(
        profile_state(b),
        Some((Some("Work".into()), 0)),
        "{ctx}: kept"
    );
    let c = profile_cursor(b);
    assert_eq!(c.version as u64, tombstone.1, "{ctx}: retained version");
    assert!(
        !c.pending_tombstone
            && !c.deleted
            && !c.server_payload
            && c.claimed
            && c.refusals == 0
            && c.first_deferred.is_none(),
        "{ctx}: protection {c:?}"
    );
    // The peer publishes the versioned undelete against the retained
    // ID/version; the deleter lands it as strictly newer live data that ends
    // its terminal deletion (sync-design.md "A terminal local physical
    // deletion now has an explicit successor disposition").
    round(b, kb, server, ops, limit, &mut Host::default());
    let live = service_profile(server);
    assert!(!live.0, "{ctx}: versioned undelete accepted");
    assert_eq!(live.2, tombstone.2, "{ctx}: same server ID");
    assert!(live.1 > tombstone.1, "{ctx}: newer version");
    round(a, ka, server, ops, limit, &mut Host::default());
    // The deleter's local Profile stays deleted: the newer live entity waits,
    // unclaimed and unmapped, for runtime discovery ("Runtime discovery may
    // create a new local identity for that global UUID, using its normal fresh
    // key/native gates"); the old basename is not reused.
    assert_eq!(profile_state(a), None, "{ctx}: deleter keeps its deletion");
    let c = profile_cursor(a);
    assert!(
        c.version as u64 == live.1 && c.server_payload && !c.claimed && !c.deleted,
        "{ctx}: deleter holds the live entity {c:?}"
    );
    assert!(!mapped(a), "{ctx}: deleter has no mapping");
    assert_not_quiescent(a, ctx);
    rediscover(a, ka, ops);
    replica::settle(a, ka, b, kb, server, ops, limit);
    assert_eq!(
        profile_state(a),
        None,
        "{ctx}: the deleted basename is not reused"
    );
    assert_eq!(
        service_profile(server),
        live,
        "{ctx}: no further publication"
    );
    for (i, c) in [profile_cursor(a), profile_cursor(b)]
        .into_iter()
        .enumerate()
    {
        assert!(
            c.version as u64 == live.1 && c.server_payload && c.claimed && !c.deleted,
            "{ctx} replica {i}: live Profile {c:?}"
        );
    }
    assert_eq!(
        profile_state(b),
        Some((Some("Work".into()), 0)),
        "{ctx}: peer kept"
    );
}

/// Why the peer retains the remotely deleted Profile.
#[derive(Clone, Copy, Debug)]
enum Protection {
    /// A persistent Agent is a permanent blocker.
    PersistentAgent,
    /// Temporary blockers past the two-hour bound, across a wall-clock
    /// regression (the original deferral clock is kept).
    DeferLimit,
}

/// sync-design.md: permanent blockers, and temporary ones past
/// `DEFER_LIMIT_MS`, protect the Profile with a terminal kind-13 decision and
/// zero native attempts; "Protection clears the server payload while
/// preserving its ID/version for versioned undelete". The peer keeps the
/// Profile, the undelete is accepted at a newer version of the same server
/// ID, the deleter's local Profile stays deleted until runtime discovery
/// creates a new local identity, and both replicas converge strictly.
#[test]
fn cov_remote_profile_protection_publishes_versioned_undelete_and_converges() {
    for limit in [1, 25] {
        for cause in [Protection::PersistentAgent, Protection::DeferLimit] {
            let ctx = format!("limit={limit} cause={cause:?}");
            two_replicas!(a, b, ka, kb, server, ops, limit, 21);
            let tombstone = publish_deletion(&mut a, &ka, &mut server, &mut ops, limit);
            let start = 4_000_000;
            let mut peer = Host::at(start);
            match cause {
                Protection::PersistentAgent => peer.blockers.persistent_agent = true,
                Protection::DeferLimit => {
                    peer.blockers.importing = true;
                    for wall in [start, start - 500, start + DEFER_LIMIT_MS - 1] {
                        peer.wall = wall;
                        round(&mut b, &kb, &mut server, &mut ops, limit, &mut peer);
                        assert_eq!(peer.log.last(), Some(&Event::ProfileDeferred), "{ctx}");
                        let c = profile_cursor(&b);
                        assert_eq!(c.first_deferred, Some(start), "{ctx}: original clock");
                        assert!(c.pending_tombstone, "{ctx}");
                    }
                    peer.wall = start + DEFER_LIMIT_MS;
                }
            }
            let before = decisions(&b);
            round(&mut b, &kb, &mut server, &mut ops, limit, &mut peer);
            assert_eq!(peer.log.last(), Some(&Event::ProfileProtected), "{ctx}");
            assert_eq!(decisions(&b), before + 1, "{ctx}: terminal decision");
            assert_eq!(native_attempts(&b), 0, "{ctx}: zero native attempts");
            assert_eq!(
                service_profile(&server),
                tombstone,
                "{ctx}: not yet published"
            );
            assert_protection_converges(
                &mut a,
                &ka,
                &mut b,
                &kb,
                &mut server,
                &mut ops,
                limit,
                &tombstone,
                &ctx,
            );
        }
    }
}

/// sync-design.md: "Unknown native outcomes spend neither refusal nor
/// elapsed-time budgets. Only an exact NotDeleted increments the
/// three-refusal count"; Unknown recovery is lookup only. A refused dispatch
/// defers with its count and a later Deleted converges; three exact refusals
/// (with Unknown lookups in between that spend nothing) protect the Profile
/// and its versioned undelete converges.
#[test]
fn cov_remote_profile_native_refusals_count_only_exact_not_deleted() {
    use NativeResult::{Deleted, NotDeleted, Unknown};
    for limit in [1, 25] {
        // One refusal, then Deleted.
        let ctx = format!("limit={limit} refused-then-deleted");
        two_replicas!(a, b, ka, kb, server, ops, limit, 31);
        let tombstone = publish_deletion(&mut a, &ka, &mut server, &mut ops, limit);
        let mut peer = Host::at(4_000_000);
        peer.answers = [NotDeleted, Deleted].into();
        round(&mut b, &kb, &mut server, &mut ops, limit, &mut peer);
        assert_eq!(peer.log, [Event::Native(NotDeleted)], "{ctx}");
        let c = profile_cursor(&b);
        assert!(
            c.pending_tombstone && c.refusals == 1 && c.claimed,
            "{ctx}: {c:?}"
        );
        assert_eq!(
            profile_state(&b),
            Some((Some("Work".into()), 0)),
            "{ctx}: refusal restores eligibility"
        );
        assert_eq!(service_profile(&server), tombstone, "{ctx}");
        assert_not_quiescent(&b, &ctx);
        round(&mut b, &kb, &mut server, &mut ops, limit, &mut peer);
        assert_eq!(
            peer.log,
            [Event::Native(NotDeleted), Event::Native(Deleted)],
            "{ctx}"
        );
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        assert_gone_everywhere([&a, &b], &server, &tombstone, &ctx);
        drop((a, b));

        // Unknown answers interleaved with three exact refusals.
        let ctx = format!("limit={limit} three-refusals");
        two_replicas!(a, b, ka, kb, server, ops, limit, 41);
        let tombstone = publish_deletion(&mut a, &ka, &mut server, &mut ops, limit);
        let mut peer = Host::at(4_000_000);
        peer.answers = [
            Unknown, Unknown, NotDeleted, Unknown, NotDeleted, NotDeleted,
        ]
        .into();
        let expected = [
            (Event::Native(Unknown), 0, 1),
            (Event::Lookup(Unknown), 0, 1),
            (Event::Lookup(NotDeleted), 1, 0),
            (Event::Native(Unknown), 1, 1),
            (Event::Lookup(NotDeleted), 2, 0),
        ];
        for (n, (event, refusals, availability)) in expected.into_iter().enumerate() {
            peer.wall = 4_000_000 + n as i64 * DEFER_LIMIT_MS;
            round(&mut b, &kb, &mut server, &mut ops, limit, &mut peer);
            assert_eq!(peer.log.last(), Some(&event), "{ctx} step {n}");
            let c = profile_cursor(&b);
            assert_eq!(c.refusals, refusals, "{ctx} step {n}: refusal count");
            assert!(
                c.pending_tombstone && c.claimed && c.first_deferred.is_none(),
                "{ctx} step {n}: no elapsed-time budget is started {c:?}"
            );
            assert_eq!(
                profile_state(&b),
                Some((Some("Work".into()), availability)),
                "{ctx} step {n}: unavailable only while the dispatch is Unknown"
            );
            assert_eq!(service_profile(&server), tombstone, "{ctx} step {n}");
            assert_not_quiescent(&b, &ctx);
        }
        // The third exact refusal exhausts the budget and protects the
        // Profile (its wall clock, far past the two-hour bound, did not).
        round(&mut b, &kb, &mut server, &mut ops, limit, &mut peer);
        assert_eq!(peer.log.last(), Some(&Event::Native(NotDeleted)), "{ctx}");
        assert_eq!(peer.log.len(), 6, "{ctx}: {:?}", peer.log);
        let refusals = peer
            .log
            .iter()
            .filter(|e| matches!(e, Event::Native(NotDeleted) | Event::Lookup(NotDeleted)))
            .count();
        assert_eq!(refusals as u64, NATIVE_REFUSAL_LIMIT, "{ctx}");
        assert!(peer.answers.is_empty(), "{ctx}");
        assert_protection_converges(
            &mut a,
            &ka,
            &mut b,
            &kb,
            &mut server,
            &mut ops,
            limit,
            &tombstone,
            &ctx,
        );
    }
}

/// Remote Space hide (sync-design.md "Durable Space window-retreat owner";
/// data_space_deletion.rs): an importing window target defers the hide with
/// no effect; the Space stays visible with its tombstone pending (not a fixed
/// point). Once the import ends, the exact Hidden receipt converges strictly.
#[test]
fn cov_remote_space_hide_deferred_while_importing_then_hidden_converges() {
    for limit in [1, 25] {
        let ctx = format!("limit={limit}");
        two_replicas!(a, b, ka, kb, server, ops, limit, 51);
        // The seeded account Space keeps the created one from being the
        // last user Space (as in m4_three_replicas_edit_and_delete_every_synced_kind).
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        let local = create_space(&mut a, &mut ops);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        let space = space_identity(&a, &local);
        assert_eq!(
            space_state(&b, &space),
            Some(("cov space".into(), 0)),
            "{ctx}"
        );
        delete_space(&mut a, &mut ops, &space);
        round(
            &mut a,
            &ka,
            &mut server,
            &mut ops,
            limit,
            &mut Host::at(3_000_000),
        );
        let mut peer = Host::at(4_000_000);
        peer.space_importing = true;
        for n in 0..2 {
            round(&mut b, &kb, &mut server, &mut ops, limit, &mut peer);
            assert_eq!(peer.log.len(), n + 1, "{ctx}");
            assert_eq!(peer.log.last(), Some(&Event::SpaceDeferred(true)), "{ctx}");
            assert_eq!(
                space_state(&b, &space),
                Some(("cov space".into(), 0)),
                "{ctx}: the Space stays visible"
            );
            assert_eq!(space_cursor(&b, &space), (true, false, false), "{ctx}");
            assert_not_quiescent(&b, &ctx);
        }
        let effects: i64 =
            b.db.query_row("SELECT count(*) FROM host_effects WHERE kind=5", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(effects, 0, "{ctx}: no window effect while deferred");
        peer.space_importing = false;
        round(&mut b, &kb, &mut server, &mut ops, limit, &mut peer);
        assert_eq!(peer.log.last(), Some(&Event::SpaceHidden), "{ctx}");
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        for (i, st) in [&a, &b].into_iter().enumerate() {
            let (pending, hidden, deleted) = space_cursor(st, &space);
            assert!(!pending && hidden && deleted, "{ctx} replica {i}");
            assert!(
                space_state(st, &space).is_none_or(|(_, visibility)| visibility != 0),
                "{ctx} replica {i}: Space hidden"
            );
        }
    }
}
