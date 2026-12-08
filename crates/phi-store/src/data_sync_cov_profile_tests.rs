//! M4 coverage cell COV-1: local Profile creation on one replica, runtime
//! remote Profile discovery on the others, and the owned Spaces' owner gate,
//! all through independent Stores and the synthetic data service.
//!
//! The replica harness's `Service` models the data commit/pull service only.
//! Key-service traffic (registry list, Profile envelope reads and the
//! registration key write) is synthesized exactly as the single-store tests
//! do: the envelope the creator's registration actually wrote is the registry
//! body every peer reads.
use super::replica_harness::{self as replica, Operations, Service};
use super::*;
use crate::data::profile_creation as creation;
use crate::data::sync::publish::{self, Preparation};
use base64::Engine;
use phi_core::ids::ProfileUuid;
use phi_core::sync::profiles::Target;
use phi_core::wire::{EntityKind, commits};

/// The new Profile's requested and native display name.
const NAME: &str = "Work";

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
fn with_native(store: &Store<'_, '_>, extra: &LocalProfileId, name: &str) -> Vec<NativeProfile> {
    let mut rows = native(store);
    rows.push(NativeProfile {
        id: extra.clone(),
        name: name.into(),
        device_only: false,
    });
    rows.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
    rows
}

fn count(store: &Store<'_, '_>, sql: &str) -> i64 {
    store.db.query_row(sql, [], |r| r.get(0)).unwrap()
}

/// Ends the replica's idle drained round (after landing its arrivals and
/// running the host's Space materialization) so the Profile review owners,
/// which require an idle data-round owner, may start.
fn idle(store: &mut Store<'_, '_>, private: &DevicePrivateKey, server: &Service, limit: usize) {
    let h = replica::pull(store, private, server, limit);
    while store
        .materialize_sync_spaces(store.token(), &h, 1000)
        .unwrap()
        .more
    {}
    store.end_sync_round(store.token(), &h, 0).unwrap();
}

/// Key-service registry: Profile UUID with its plaintext envelope content
/// (Profile key, name, default flag), in registry order. The harness gives
/// every replica its own account root key, so each read is answered by
/// sealing the same content under the reading replica's ARK: the service
/// payload a shared-ARK account would serve, synthesized as the single-store
/// tests do.
#[derive(Default)]
struct Registry(Vec<(String, [u8; 32], String, Option<bool>)>);
impl Registry {
    fn list(&self) -> Vec<u8> {
        serde_json::to_vec(
            &self
                .0
                .iter()
                .map(|(id, ..)| serde_json::json!({"profile_uuid":id}))
                .collect::<Vec<_>>(),
        )
        .unwrap()
    }
    fn envelope(&self, id: &str, ark: &SymmetricKey) -> Vec<u8> {
        let (_, key, name, default) = self.0.iter().find(|(i, ..)| i == id).unwrap();
        profiles::seal(&SymmetricKey::from_bytes(key).unwrap(), name, *default, ark).unwrap()
    }
    fn body(&self, id: &str, ark: &SymmetricKey) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"profile_uuid":id,"profile_key_envelope":base64::engine::general_purpose::STANDARD.encode(self.envelope(id, ark))})).unwrap()
    }
    /// Records the envelope a replica wrote, opened with that replica's ARK.
    fn add(&mut self, id: &str, envelope: &[u8], ark: &SymmetricKey) {
        let p = profiles::Payload::open(envelope, ark).unwrap();
        self.0.push((
            id.into(),
            *p.key().expose(),
            p.name().into(),
            p.is_default(),
        ));
    }
}
fn ark(
    store: &Store<'_, '_>,
    proof: &DeviceAuthorization,
    private: &DevicePrivateKey,
) -> SymmetricKey {
    store
        .open_authorized_ark(store.token(), proof, private)
        .unwrap()
}
/// The registry as it stands after pairing: the account Default Profile.
fn initial_registry(store: &Store<'_, '_>) -> Registry {
    Registry(vec![(
        metadata_tests::mapped(store).0,
        [72; 32],
        "Default".into(),
        Some(true),
    )])
}

/// Local native Profile creation (data_profile_creation.rs): name check with a
/// fresh native observation, issue, `Created` receipt, completion observation.
fn create_profile(store: &mut Store<'_, '_>, ops: &mut Operations, local: &LocalProfileId) {
    let op = ops.next();
    let creation::Start::Check(q) = store
        .begin_profile_creation(store.token(), op, NAME.into())
        .unwrap()
    else {
        panic!("creation check")
    };
    let names = creation::Names {
        native: native(store),
        unavailable: false,
    };
    let prepared = store
        .finish_profile_creation_check(q, Some(names))
        .unwrap()
        .unwrap();
    assert_eq!(prepared.request.name, NAME);
    let a = store.issue_profile_creation(store.token(), op).unwrap();
    store
        .finish_profile_creation(
            a,
            creation::Outcome::Created {
                local: local.clone(),
                incarnation: replica::NATIVE_INCARNATION,
            },
        )
        .unwrap();
    let a = store.observe_profile_creation(store.token(), op).unwrap();
    let observed = with_native(store, local, NAME);
    let done = store
        .complete_profile_creation(
            a,
            creation::Observation {
                local: local.clone(),
                incarnation: replica::NATIVE_INCARNATION,
                native: observed,
            },
        )
        .unwrap();
    assert_eq!(done.stage, creation::Stage::Completed);
}

/// Runtime local registration (data_sync_profile_registration.rs) of the one
/// unmapped local: review (inventory, registry list, key reads), reservation,
/// key-create child (read Missing, write, read back) and the completion
/// inventory. Adds the written envelope to the registry and returns the
/// minted global identity.
fn register(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    ops: &mut Operations,
    registry: &mut Registry,
    local: &LocalProfileId,
) -> ProfileUuid {
    use sync::profiles::register::{CompletionWork, Work};
    let proof = fresh(store, private);
    let a = store
        .begin_profile_registration_review(store.token(), current_domain(store), &proof, private, 0)
        .unwrap();
    let r = a.handle().clone();
    let a = store
        .finish_profile_registration_inventory(a, InventoryResult::Observed(native(store)), 0)
        .unwrap();
    store
        .finish_profile_registration_list(a, 200, &registry.list(), 0)
        .unwrap();
    let s = loop {
        match store
            .next_profile_registration_review(store.token(), &r, 0)
            .unwrap()
        {
            Work::Read(a) => {
                let body = registry.body(a.profile().as_str(), &ark(store, &proof, private));
                store
                    .finish_profile_registration_key(a, 200, &body, private, 0)
                    .unwrap();
            }
            Work::Eligible(s) => break s,
            _ => panic!("registration review did not reach the eligible local"),
        }
    };
    assert_eq!(s.local(), local);
    let op = ops.next();
    let registered = store
        .reserve_profile_registration(s, op, private, 0)
        .unwrap();
    let a = store
        .issue_key_read(store.token(), registered.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Missing, private)
        .unwrap();
    let a = store
        .issue_key_write(store.token(), registered.key_operation, &proof)
        .unwrap();
    let envelope = a.envelope().to_vec();
    store
        .finish_key_write(a, key_effects::WriteResult::Applied)
        .unwrap();
    let a = store
        .issue_key_read(store.token(), registered.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&envelope), private)
        .unwrap();
    let CompletionWork::Observe(a) = store
        .issue_profile_registration_completion(store.token(), &r, op, private, 0)
        .unwrap()
    else {
        panic!("registration completion")
    };
    store
        .finish_profile_registration_completion(
            a,
            InventoryResult::Observed(native(store)),
            private,
            0,
        )
        .unwrap();
    registry.add(
        registered.profile.as_str(),
        &envelope,
        &ark(store, &proof, private),
    );
    registered.profile
}

/// Starts a registration review with a fresh inventory and the current
/// registry, answers its key reads and returns the first non-read work,
/// described. The review is read-only; a later Profile owner retires it.
fn registration_probe(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    registry: &Registry,
) -> &'static str {
    use sync::profiles::register::Work;
    let proof = fresh(store, private);
    let a = store
        .begin_profile_registration_review(store.token(), current_domain(store), &proof, private, 0)
        .unwrap();
    let r = a.handle().clone();
    let a = store
        .finish_profile_registration_inventory(a, InventoryResult::Observed(native(store)), 0)
        .unwrap();
    store
        .finish_profile_registration_list(a, 200, &registry.list(), 0)
        .unwrap();
    loop {
        match store
            .next_profile_registration_review(store.token(), &r, 0)
            .unwrap()
        {
            Work::Read(a) => {
                let body = registry.body(a.profile().as_str(), &ark(store, &proof, private));
                store
                    .finish_profile_registration_key(a, 200, &body, private, 0)
                    .unwrap();
            }
            Work::Wait => return "wait",
            Work::Eligible(_) => return "eligible",
            Work::Blocked => return "blocked",
            Work::Done => return "done",
        }
    }
}

/// One creator round: drain the pull, then publish until no change, answering
/// the ordered publisher's fresh native inventory request for a mapped
/// Profile without a cursor (initial publication) as the host would. Returns
/// how many requests were delivered and whether an inventory was requested.
fn publish_round(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
    limit: usize,
) -> (usize, bool) {
    let before = server.deliveries.len();
    let mut observed = false;
    let h = replica::pull(store, private, server, limit);
    for _ in 0..128 {
        let attempt = match store
            .prepare_sync_next(store.token(), &h, ops.next(), private)
            .unwrap()
        {
            Preparation::Ready(p) => store.issue_sync_commit(store.token(), p, private).unwrap(),
            Preparation::ObserveProfiles(a) => {
                observed = true;
                store
                    .finish_sync_profile_inventory(a, InventoryResult::Observed(native(store)))
                    .unwrap();
                continue;
            }
            Preparation::Blocked(publish::Block::MetadataPending) => continue,
            Preparation::Blocked(publish::Block::Dependency | publish::Block::PinScope)
            | Preparation::NoChange => {
                store.end_sync_round(store.token(), &h, 0).unwrap();
                return (server.deliveries.len() - before, observed);
            }
            other => panic!("unexpected creator preparation: {other:?}"),
        };
        let body = server.commit(attempt.device_id(), attempt.body());
        match replica::accept(store, attempt, &body) {
            publish::Progress::Accepted => {}
            publish::Progress::PullRequired => {
                replica::pull_remaining(store, &h, private, server, limit)
            }
            other => panic!("unexpected creator commit result: {other:?}"),
        }
    }
    panic!("creator publication did not drain")
}

/// CreateSpace in the given local Profile.
fn create_space(
    store: &mut Store<'_, '_>,
    ops: &mut Operations,
    profile: &LocalProfileId,
) -> String {
    let outcome = command(
        store,
        ops,
        Command::CreateSpace(phi_core::commands::CreateSpace {
            profile: profile.clone(),
            name: "Work space".into(),
            color_hex: "#456".into(),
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
/// (local owner Profile, visibility) of the materialized Space with this
/// identity, if any.
fn space_owner(store: &Store<'_, '_>, identity: &[u8]) -> Option<(String, i64)> {
    store
        .db
        .query_row(
            "SELECT s.profile_id,s.visibility FROM spaces s JOIN space_mappings m ON m.local_ref_kind=1 AND m.local_ref_id=s.local_id WHERE m.global_uuid=?",
            [identity],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .unwrap()
}
/// (local Profile, display name, availability) mapped to this global identity.
fn mapped_local(store: &Store<'_, '_>, global: &[u8]) -> Option<(String, Option<String>, i64)> {
    store
        .db
        .query_row(
            "SELECT p.local_id,p.display_name,p.availability FROM profile_mappings m JOIN profiles p ON p.local_id=m.local_id WHERE m.global_uuid=?",
            [global],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .unwrap()
}
/// (pending inbound, local claim) of one cursor.
fn cursor(store: &Store<'_, '_>, kind: i64, identity: &[u8]) -> Option<(bool, Option<String>)> {
    store
        .db
        .query_row(
            "SELECT pending_inbound IS NOT NULL,local_claim FROM entity_cursors WHERE kind=? AND identity=?",
            rusqlite::params![kind, identity],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .unwrap()
}
fn has_profile(server: &Service, global: &ProfileUuid) -> bool {
    server.entities(commits::Kind::Profile).iter().any(
        |e| matches!(&e.kind, Some(EntityKind::Profile(p)) if p.profile_uuid == global.as_str()),
    )
}
fn has_space(server: &Service, identity: &[u8]) -> bool {
    server.entities(commits::Kind::Space).iter().any(
        |e| matches!(&e.kind, Some(EntityKind::Space(s)) if s.space_uuid.as_bytes() == identity),
    )
}

/// How a peer resolves its claim.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Expect {
    /// Native creation reporting this new local identity.
    Create(&'static str),
    /// Adoption of this existing unmapped same-name local.
    Adopt(&'static str),
}

/// Runtime discovery on a peer (data_sync_profiles.rs and the claim, native
/// create and completion owners): fresh native inventory, registry list,
/// envelope reads of unmapped live candidates, name comparison, claim
/// reservation, child key read, native creation when selected, and atomic
/// mapping completion. Returns the claimed remote.
fn discover(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    ops: &mut Operations,
    registry: &Registry,
    expect: Expect,
    before_completion: &mut dyn FnMut(&mut Operations),
) -> ProfileUuid {
    use sync::profiles::Work;
    use sync::profiles::claims::{completion, native};
    let proof = fresh(store, private);
    let a = store
        .begin_profile_discovery(store.token(), current_domain(store), &proof, private, 0)
        .unwrap();
    let h = a.handle().clone();
    let a = store
        .finish_profile_discovery_inventory(a, InventoryResult::Observed(native(store)), 0)
        .unwrap();
    store
        .finish_profile_discovery_list(a, 200, &registry.list(), 0)
        .unwrap();
    let claim = loop {
        match store.next_profile_discovery(store.token(), &h, 0).unwrap() {
            Work::Read(a) => {
                let body = registry.body(a.profile().as_str(), &ark(store, &proof, private));
                store
                    .finish_profile_discovery_key(a, 200, &body, private, 0)
                    .unwrap();
            }
            Work::Compare(a) => {
                assert_eq!(a.name(), NAME);
                let flags: Vec<bool> = a.locals().iter().map(|l| l.name == NAME).collect();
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
    let remote = claim.profile().clone();
    match (expect, claim.target()) {
        (Expect::Create(_), Target::Create) => {}
        (Expect::Adopt(want), Target::Adopt { local, is_default }) => {
            assert_eq!(local.as_str(), want);
            assert!(!is_default);
        }
        (expect, target) => panic!("claim target {target:?}, expected {expect:?}"),
    }
    let op = ops.next();
    let reserved = store.reserve_profile_claim(claim, op, 0).unwrap();
    let envelope = registry.envelope(remote.as_str(), &ark(store, &proof, private));
    let a = store
        .issue_key_read(store.token(), reserved.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&envelope), private)
        .unwrap();
    let inventory = match expect {
        Expect::Create(local) => {
            let local = LocalProfileId::new(local.into()).unwrap();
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
            assert_eq!(effect.name.as_deref(), Some(NAME));
            let a = store
                .issue_profile_claim_create(&h, op, private, 0)
                .unwrap();
            let created = store
                .finish_profile_claim_create(a, native::Outcome::Created(local.clone()))
                .unwrap();
            assert_eq!(created.local.as_ref(), Some(&local));
            with_native(store, &local, NAME)
        }
        Expect::Adopt(_) => native(store),
    };
    before_completion(ops);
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
    remote
}

macro_rules! replicas {
    ($n:literal, $base:expr, $fs:ident, $locks:ident, $controls:ident) => {
        let $fs: Vec<_> = (0..$n as u8)
            .map(|i| Fixture::new_replica("account", [$base + i; 16]))
            .collect();
        for f in &$fs {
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
        let mut $locks: Vec<_> = $fs
            .iter()
            .map(|f| locking::AccountLock::acquire(&f.dir).unwrap())
            .collect();
        let mut $controls: Vec<_> = $locks
            .iter_mut()
            .zip(&$fs)
            .map(|(l, f)| ControlStore::open(l, &f.identity).unwrap())
            .collect();
    };
}

/// COV-1: a Profile created locally on replica A is registered and initially
/// published; replica B discovers it by native creation and replica C, which
/// has an independent unmapped same-name local, by adoption. A Space created
/// in the new Profile on A parks on each peer while its owner is unmapped and
/// lands bound to the discovered local Profile, visible, after mapping
/// completion. Every replica ends at the strict fixed point.
#[test]
fn cov_profile_created_on_one_replica_is_discovered_and_its_spaces_follow_the_mapping() {
    for limit in [1, 25] {
        replicas!(3, 201u8, fs, locks, controls);
        let [ca, cb, cc] = &mut controls[..] else {
            unreachable!()
        };
        let mut a = Store::open(ca, &fs[0].path).unwrap();
        let mut b = Store::open(cb, &fs[1].path).unwrap();
        let mut c = Store::open(cc, &fs[2].path).unwrap();
        let ka = replica::initialize(&mut a, 211);
        let kb = replica::initialize(&mut b, 212);
        let kc = replica::initialize(&mut c, 213);
        let keys = [&ka, &kb, &kc];
        let mut server = Service::default();
        server.seed_profile(&a);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        let mut ops = Operations::default();
        replica::settle_all(
            &mut [&mut a, &mut b, &mut c],
            &keys,
            &[0, 1, 2],
            &mut server,
            &mut ops,
            limit,
        );
        let mut registry = initial_registry(&a);

        // A: local creation, registration, owned Space, initial publication.
        idle(&mut a, &ka, &server, limit);
        let created = LocalProfileId::new("Profile 1".into()).unwrap();
        create_profile(&mut a, &mut ops, &created);
        let global = register(&mut a, &ka, &mut ops, &mut registry, &created);
        let gb = global.as_bytes().to_vec();
        assert_eq!(
            mapped_local(&a, &gb),
            Some((created.as_str().into(), Some(NAME.into()), 0))
        );
        let space_local = create_space(&mut a, &mut ops, &created);
        let mut observed = false;
        for _ in 0..4 {
            let (sent, o) = publish_round(&mut a, &ka, &mut server, &mut ops, limit);
            observed |= o;
            if sent == 0 {
                break;
            }
        }
        assert!(
            observed,
            "initial publication observes a fresh native inventory"
        );
        let space = space_identity(&a, &space_local);
        assert!(has_profile(&server, &global), "Profile published");
        assert!(has_space(&server, &space), "owned Space published");

        // B and C pull: the remote Profile is unmapped and its Space parks.
        for (store, key) in [(&mut b, &kb), (&mut c, &kc)] {
            idle(store, key, &server, limit);
            assert_eq!(mapped_local(store, &gb), None);
            assert_eq!(space_owner(store, &space), None, "Space not materialized");
            assert_eq!(
                cursor(store, 2, &space).map(|c| c.0),
                Some(true),
                "Space input parked for its owner"
            );
            assert_eq!(
                cursor(store, 6, &gb),
                Some((true, None)),
                "remote Profile held unclaimed"
            );
        }
        // C independently creates a same-name local after hearing of the
        // remote; discovery must adopt it rather than create another.
        let adopted = LocalProfileId::new("Profile 2".into()).unwrap();
        create_profile(&mut c, &mut ops, &adopted);
        // sync-design.md "Runtime local registration implementation": a live,
        // unclaimed, readable remote Profile holds registration until
        // discovery can claim it, so C's same-name local is not registered
        // as a second account Profile. The same review offered A's unmapped
        // local as Eligible; here it selects nothing (Blocked).
        let held = registration_probe(&mut c, &kc, &registry);
        assert_eq!(
            held, "blocked",
            "limit={limit}: registration held by the remote"
        );

        let rb = discover(
            &mut b,
            &kb,
            &mut ops,
            &registry,
            Expect::Create("Profile 9"),
            &mut |_| {},
        );
        let rc = discover(
            &mut c,
            &kc,
            &mut ops,
            &registry,
            Expect::Adopt("Profile 2"),
            &mut |_| {},
        );
        assert_eq!(rb, global);
        assert_eq!(rc, global);

        replica::settle_all(
            &mut [&mut a, &mut b, &mut c],
            &keys,
            &[0, 1, 2],
            &mut server,
            &mut ops,
            limit,
        );
        for (store, local, who) in [
            (&a, created.as_str(), "A"),
            (&b, "Profile 9", "B"),
            (&c, "Profile 2", "C"),
        ] {
            assert_eq!(
                mapped_local(store, &gb),
                Some((local.into(), Some(NAME.into()), 0)),
                "{who} limit={limit}"
            );
            assert_eq!(
                space_owner(store, &space),
                Some((local.into(), 0)),
                "{who} limit={limit}: Space bound to the discovered local Profile"
            );
            assert_eq!(
                count(store, "SELECT count(*) FROM profiles"),
                2,
                "{who} limit={limit}: one native Profile per account Profile"
            );
            assert_eq!(
                count(store, "SELECT count(*) FROM profile_mappings"),
                2,
                "{who} limit={limit}"
            );
        }
        assert_eq!(
            server.entities(commits::Kind::Profile).len(),
            2,
            "limit={limit}: no second account Profile was registered"
        );
    }
}

/// Local deletion of a mapped user Space: review with the window
/// observation, dispatch, exact `Hidden` receipt (the host's Store calls).
fn delete_space(store: &mut Store<'_, '_>, ops: &mut Operations, identity: &[u8]) {
    use crate::data::space_deletion::{
        Observation, Outcome as Hide,
        local::{Decision, Start},
    };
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
            Observation::Present {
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
/// The user deletes the new Profile on its creator: its live child Space
/// first (sync-design.md "Profile deletion is a durable saga": the Store
/// admits completed child-Space domains; live child topologies stay gated),
/// then the Profile itself.
fn delete_created(
    store: &mut Store<'_, '_>,
    ops: &mut Operations,
    local: &LocalProfileId,
    space: &[u8],
) {
    delete_space(store, ops, space);
    delete_profile(store, ops, local);
}
/// Local deletion of a created Profile: review, native check, dispatch,
/// `Deleted` native receipt (the host's Store calls).
fn delete_profile(store: &mut Store<'_, '_>, ops: &mut Operations, local: &LocalProfileId) {
    use crate::data::profile_deletion::{NativeBlockers, Observation, Start, Work};
    let operation = ops.next();
    let observed = || Observation::Present {
        local: local.clone(),
        incarnation: replica::NATIVE_INCARNATION,
        blockers: NativeBlockers::default(),
    };
    let Start::Review(review) = store
        .request_local_profile_deletion(store.token(), operation, local, 0)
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
        .finish_profile_deletion_at(
            a,
            phi_core::sync::profile_deletion::NativeResult::Deleted,
            0,
            3_000_100,
        )
        .unwrap();
}
/// Publishes the creator's pending work in fresh rounds until nothing is sent.
fn publish_all(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
    limit: usize,
) -> bool {
    let mut observed = false;
    for _ in 0..8 {
        let (sent, o) = publish_round(store, private, server, ops, limit);
        observed |= o;
        if sent == 0 {
            return observed;
        }
    }
    panic!("creator publication did not settle")
}

/// A wall clock past every deletion in these tests plus the 30-day retention.
const RETENTION_WALL_MS: i64 = 10_000_000_000_000;

#[derive(Clone, Copy, Debug)]
enum Deletion {
    /// The creator's tombstones reach the peer before its discovery starts.
    BeforeDiscovery,
    /// The creator deletes and publishes after the peer reserved its claim
    /// and created the native Profile, before mapping completion.
    DuringClaim,
}

/// COV-1 delete-in-flight: the creator deletes its new Profile (cascading
/// its owned Space) while a peer has only parked it, or while the peer's
/// claim is in flight. sync-design.md "Profile tombstone" routing: an
/// unmapped identity finalizes directly and discovery, which requires a live
/// Profile entity, claims nothing; a mapped identity (claim completed before
/// the tombstone arrived) awaits fresh blocker/incarnation review and is then
/// deleted by the remote decision. Either way no replica keeps the Profile
/// or its Space, and both reach the strict fixed point with equal projections.
#[test]
fn cov_profile_deleted_by_its_creator_while_peer_discovery_is_pending_or_in_flight() {
    for limit in [1, 25] {
        for deletion in [Deletion::BeforeDiscovery, Deletion::DuringClaim] {
            let ctx = format!("limit={limit} {deletion:?}");
            replicas!(2, 221u8, fs, locks, controls);
            let [ca, cb] = &mut controls[..] else {
                unreachable!()
            };
            let mut a = Store::open(ca, &fs[0].path).unwrap();
            let mut b = Store::open(cb, &fs[1].path).unwrap();
            let ka = replica::initialize(&mut a, 231);
            let kb = replica::initialize(&mut b, 232);
            let mut server = Service::default();
            server.seed_profile(&a);
            server.seed(commits::Kind::Space, &bookmark_tests::space());
            let mut ops = Operations::default();
            replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
            let mut registry = initial_registry(&a);
            idle(&mut a, &ka, &server, limit);
            let created = LocalProfileId::new("Profile 1".into()).unwrap();
            create_profile(&mut a, &mut ops, &created);
            let global = register(&mut a, &ka, &mut ops, &mut registry, &created);
            let gb = global.as_bytes().to_vec();
            let space_local = create_space(&mut a, &mut ops, &created);
            assert!(
                publish_all(&mut a, &ka, &mut server, &mut ops, limit),
                "{ctx}"
            );
            let space = space_identity(&a, &space_local);
            idle(&mut b, &kb, &server, limit);
            assert_eq!(
                cursor(&b, 6, &gb),
                Some((true, None)),
                "{ctx}: held unclaimed"
            );
            assert_eq!(
                cursor(&b, 2, &space).map(|c| c.0),
                Some(true),
                "{ctx}: Space parked"
            );
            match deletion {
                Deletion::BeforeDiscovery => {
                    delete_created(&mut a, &mut ops, &created, &space);
                    publish_all(&mut a, &ka, &mut server, &mut ops, limit);
                    assert!(!has_profile(&server, &global), "{ctx}: Profile tombstoned");
                    assert!(!has_space(&server, &space), "{ctx}: Space tombstoned");
                    idle(&mut b, &kb, &server, limit);
                    assert_eq!(space_owner(&b, &space), None, "{ctx}");
                    // Discovery requires a live Profile entity: nothing to read.
                    use sync::profiles::Work;
                    let proof = fresh(&mut b, &kb);
                    let s = b
                        .begin_profile_discovery(b.token(), current_domain(&b), &proof, &kb, 0)
                        .unwrap();
                    let h = s.handle().clone();
                    let s = b
                        .finish_profile_discovery_inventory(
                            s,
                            InventoryResult::Observed(native(&b)),
                            0,
                        )
                        .unwrap();
                    b.finish_profile_discovery_list(s, 200, &registry.list(), 0)
                        .unwrap();
                    assert!(
                        matches!(
                            b.next_profile_discovery(b.token(), &h, 0).unwrap(),
                            Work::Done
                        ),
                        "{ctx}: a tombstoned remote is not a discovery candidate"
                    );
                }
                Deletion::DuringClaim => {
                    let remote = discover(
                        &mut b,
                        &kb,
                        &mut ops,
                        &registry,
                        Expect::Create("Profile 9"),
                        &mut |ops| {
                            delete_created(&mut a, ops, &created, &space);
                            publish_all(&mut a, &ka, &mut server, ops, limit);
                        },
                    );
                    assert_eq!(remote, global);
                    assert!(!has_profile(&server, &global), "{ctx}: Profile tombstoned");
                    assert_eq!(
                        mapped_local(&b, &gb).map(|m| m.0),
                        Some("Profile 9".into()),
                        "{ctx}: claim completed before the tombstone arrived"
                    );
                }
            }
            // Strict settle before the retention purge. The deleted Profile
            // cursor differs only in its reconciled baseline: the author
            // keeps the reconciled projection of its own publication, while B
            // never reconciled one in BeforeDiscovery (it never landed the
            // live arrival before the tombstone). The harness's deleted-cursor
            // baseline rule (deleted, unclaimed cursors compare without their
            // baseline) covers exactly that difference.
            replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
            let peer_baseline = matches!(deletion, Deletion::DuringClaim);
            for (store, who, baseline) in [(&a, "A", true), (&b, "B", peer_baseline)] {
                let (unclaimed, retained): (bool, bool) = store
                    .db
                    .query_row(
                        "SELECT deleted_at_ms IS NOT NULL AND local_claim IS NULL AND purged=0,reconciled_payload IS NOT NULL FROM entity_cursors WHERE kind=6 AND identity=?",
                        [gb.as_slice()],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .unwrap();
                assert!(unclaimed, "{ctx} {who}: deleted, unclaimed, not purged");
                assert_eq!(retained, baseline, "{ctx} {who}: baseline");
            }
            for (store, key) in [(&mut a, &ka), (&mut b, &kb)] {
                let h = replica::pull(store, key, &server, limit);
                let swept = store
                    .sweep_sync_profile_retention(store.token(), &h, RETENTION_WALL_MS)
                    .unwrap();
                assert_eq!(
                    swept.purged, 1,
                    "{ctx}: the deleted Profile cursor is purged"
                );
                store.end_sync_round(store.token(), &h, 0).unwrap();
            }
            replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
            let key = (6i64, gb.clone());
            for (store, who) in [(&a, "A"), (&b, "B")] {
                let p = replica::projection(store);
                let view = &p.cursors[&key];
                let baseline: bool = store
                    .db
                    .query_row(
                        "SELECT reconciled_payload IS NOT NULL FROM entity_cursors WHERE kind=6 AND identity=?",
                        [gb.as_slice()],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert!(
                    view.deleted && view.server.is_none() && !baseline,
                    "{ctx} {who}: retention purged the deleted Profile cursor: {view:?}"
                );
                assert_eq!(mapped_local(store, &gb), None, "{ctx} {who}: no mapping");
                assert_eq!(space_owner(store, &space), None, "{ctx} {who}: no Space");
                assert_eq!(
                    count(store, "SELECT count(*) FROM profiles WHERE availability=0"),
                    1,
                    "{ctx} {who}: only Default remains available"
                );
            }
            assert!(
                b.profile_claim_creations(b.token()).unwrap().is_empty(),
                "{ctx}: no outstanding native creation"
            );
        }
    }
}
