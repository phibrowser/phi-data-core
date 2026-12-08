//! Witnesses of device-only Profiles (`docs/sync-design.md`, "Device-only
//! Profiles") at a pairing: a device that joins with a device-only Profile
//! pairs without it (no choice, no mapping, nothing published), an account
//! Profile of the same name is never adopted onto it, and a reset or a
//! removal followed by a new pairing leaves it out again.
use super::replica_harness::{self as replica, Operations, Service};
use super::*;
use crate::data::profile_reconcile::Reconciliation;
use phi_core::{
    commands::CreateSpace,
    ids::ProfileUuid,
    keys::{SymmetricKey, profiles as key_profiles},
    pairing::profiles::Decision,
};

const AGENT: &str = "Profile 7";
const AGENT_NAME: &str = "Phi Agent (reserved)";

fn agent() -> LocalProfileId {
    LocalProfileId::new(AGENT.into()).unwrap()
}
/// Takes the agents' Profile in as device-only and gives it a Space.
fn with_agent(store: &mut Store<'_, '_>) {
    let list = [
        pairing_review::NativeProfile {
            id: LocalProfileId::new("Default".into()).unwrap(),
            name: "Local".into(),
            device_only: false,
        },
        pairing_review::NativeProfile {
            id: agent(),
            name: AGENT_NAME.into(),
            device_only: true,
        },
    ];
    assert!(matches!(
        store.reconcile_native_profiles(store.token(), &list).unwrap(),
        Reconciliation::Changed { ref changed, .. } if changed.taken_in == [agent()]
    ));
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([0xa1; 16]),
        expected_revision: None,
        command: Command::CreateSpace(CreateSpace {
            profile: agent(),
            name: "Agent work".into(),
            color_hex: "#123456".into(),
            icon_name: "phi:work".into(),
            root_title: "Bookmarks".into(),
            after: None,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::SpaceCreated { .. }
    ));
}
/// The rows of the agents' Profile, its Spaces and their tab rows.
fn agent_rows(db: &Connection) -> Vec<Vec<rusqlite::types::Value>> {
    let mut out = Vec::new();
    for sql in [
        "SELECT local_id,guid,display_name,availability,scope FROM profiles WHERE local_id=?1",
        "SELECT * FROM spaces WHERE profile_id=?1 ORDER BY local_id",
        "SELECT * FROM tab_rows WHERE profile_id=?1 ORDER BY local_id",
    ] {
        let mut q = db.prepare(sql).unwrap();
        let n = q.column_count();
        out.extend(
            q.query_map([AGENT], |r| {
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
fn mapped(db: &Connection) -> Vec<String> {
    db.prepare("SELECT local_id FROM profile_mappings ORDER BY local_id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn agent_space_mappings(db: &Connection) -> i64 {
    db.query_row(
        "SELECT count(*) FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id IN (SELECT local_id FROM spaces WHERE profile_id=?)",
        [AGENT],
        |r| r.get(0),
    )
    .unwrap()
}

/// A device that joins with a device-only Profile pairs without it: the
/// review needs no choice for it, the pairing maps `Default` only, and the
/// first rounds publish nothing of it and do not pause.
#[test]
fn a_joining_device_pairs_without_its_device_only_profile() {
    let f = Fixture::new_replica("account", [150; 16]);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    with_agent(&mut store);
    let before = agent_rows(&store.db);
    let key = replica::initialize(&mut store, 150);
    assert_eq!(mapped(&store.db), ["Default"]);
    assert_eq!(agent_rows(&store.db), before);
    // The mapping pause does not count it as a Profile waiting for its
    // registration.
    let pause = store.profile_mapping_pause(store.token()).unwrap();
    assert!(!pause.paused(), "{pause:?}");
    assert!(!pause.locals().contains(&agent()));
    let mut server = Service::default();
    server.seed_profile(&store);
    let mut ops = Operations::default();
    for _ in 0..2 {
        replica::round(&mut store, &key, &mut server, &mut ops, 25);
    }
    assert_eq!(mapped(&store.db), ["Default"]);
    assert_eq!(agent_space_mappings(&store.db), 0);
    assert_eq!(agent_rows(&store.db), before);
}

/// An account Profile named exactly as the device-only Profile cannot be
/// adopted onto it: the review refuses that choice, as for a Profile that is
/// not on the device, and the account Profile becomes a new native Profile
/// (the host's name check then suffixes the name).
#[test]
fn an_account_profile_of_the_same_name_is_not_adopted_onto_a_device_only_profile() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    with_agent(&mut store);
    let (private, _, proof, ark) = pairing_preview_tests::setup(&mut store);
    let seal = |key: u8, name: &str, default: bool| {
        key_profiles::seal(
            &SymmetricKey::from_bytes(&[key; 32]).unwrap(),
            name,
            Some(default),
            &ark,
        )
        .unwrap()
    };
    let remote = ProfileUuid::new("account-agent".into()).unwrap();
    let rows = vec![
        (
            ProfileUuid::new("account-default".into()).unwrap(),
            seal(39, "Account", true),
        ),
        (remote.clone(), seal(40, AGENT_NAME, false)),
    ];
    let native = native_list(&store.db);
    assert!(native.iter().any(|p| p.id == agent() && p.device_only));
    let h = pairing_key_tests::preview_registry(&mut store, &proof, &private, &rows, 0);
    let a = store.issue_pairing_review(store.token(), &h, 0).unwrap();
    let h = store
        .finish_pairing_review(a, InventoryResult::Observed(native.clone()), 0)
        .unwrap();
    let mut adopt = pairing_review::Choices::default();
    adopt.remotes.insert(
        remote.clone(),
        phi_core::pairing::profiles::RemoteChoice::Adopt(agent()),
    );
    assert!(
        store.choose_pairing(store.token(), &h, adopt, 0).is_err(),
        "the device-only Profile is no candidate"
    );
    let mut create = pairing_review::Choices::default();
    create.remotes.insert(
        remote.clone(),
        phi_core::pairing::profiles::RemoteChoice::CreateLocal,
    );
    let confirmed = pairing_key_tests::confirm_registry(
        &mut store, &proof, &private, &rows, 1, &native, create,
    );
    let parent = store
        .begin_pairing_keys(
            store.token(),
            OperationId::from_bytes([229; 16]),
            &confirmed,
            &private,
            2,
        )
        .unwrap();
    assert!(
        parent
            .profiles
            .iter()
            .all(|d| !matches!(d, Decision::Adopt { local, .. } if *local == agent())),
        "{:?}",
        parent.profiles
    );
    assert!(
        parent
            .profiles
            .iter()
            .any(|d| matches!(d, Decision::CreateLocal { remote: r, name } if *r == remote && name == AGENT_NAME)),
        "{:?}",
        parent.profiles
    );
}
