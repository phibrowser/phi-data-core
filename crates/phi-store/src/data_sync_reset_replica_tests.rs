//! Reset flows witnessed across independent replicas and the synthetic service:
//! last-device account reset (PHI-1797, `reset-operations`, `not_last_device`)
//! and account deletion with the orchestrator's purge (PHI-1798).
use super::bookmark_replica_tests::tree;
use super::replica_harness::{self as replica, Operations, Service};
use super::*;
use crate::data::cleanup::{Cleanup, Mode, Phase, ResetRefusal};
use crate::data::tests::cleanup_tests::completion_tests::{cleanup_from, finish_ready_cleanup};
use phi_core::{keys::reset, wire::commits};

/// The registration journal every synthetic replica pairs through.
pub(super) fn registration() -> OperationId {
    OperationId::from_bytes([191; 16])
}
pub(super) fn op(n: u8) -> OperationId {
    let mut id = [0x5e; 16];
    id[15] = n;
    OperationId::from_bytes(id)
}
fn device(key: &DevicePrivateKey) -> String {
    key.public_key().unwrap().id()
}
pub(super) fn replicas<const N: usize>(seeds: [u8; N]) -> [Fixture; N] {
    seeds.map(|seed| {
        let f = Fixture::new_replica("account", [seed; 16]);
        f.connection().execute_batch("DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1").unwrap();
        f
    })
}
/// Dispatch the journaled reset through the service. `deliver` false models a
/// request the service applied whose response was lost.
fn send_reset(
    store: &mut Store<'_, '_>,
    server: &mut Service,
    operation: OperationId,
    deliver: bool,
) -> Option<Cleanup> {
    let a = store.issue_cleanup_reset(store.token(), operation).unwrap();
    let c = a.cleanup().clone();
    let (status, body) = server.reset(
        &reset::path(c.operation),
        &reset::body(&c.device.id()).unwrap(),
    );
    if !deliver {
        return None;
    }
    let response = reset::classify_exact(status, &body, c.operation, &c.device.id());
    Some(store.finish_cleanup_reset(a, &response).unwrap())
}
fn reset_refused(
    store: &mut Store<'_, '_>,
    server: &mut Service,
    operation: OperationId,
) -> ResetRefusal {
    store
        .stage_sync_cleanup(store.token(), operation, registration(), Mode::ResetAccount)
        .unwrap();
    let c = send_reset(store, server, operation, true).unwrap();
    assert_eq!(c.phase, Phase::Rejected);
    // Rejected releases the gate at once: the replica keeps syncing.
    assert!(store.require_sync_available().is_ok());
    c.reset_refusal.unwrap()
}
fn count(store: &Store<'_, '_>, sql: &str) -> i64 {
    store.db.query_row(sql, [], |r| r.get(0)).unwrap()
}
fn bookmarks(store: &Store<'_, '_>) -> i64 {
    count(
        store,
        "SELECT count(*) FROM tab_rows t WHERE row_kind IN(1,2) AND NOT EXISTS(SELECT 1 FROM bookmark_roots r WHERE r.root_id=t.local_id)",
    )
}
/// After the account is gone, a still-running device sends its persisted
/// birthday, receives NOT_MY_BIRTHDAY, latches reconfiguration durably and can
/// neither pull nor publish into the emptied account.
fn assert_stale_device_latches(
    store: &mut Store<'_, '_>,
    key: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
) {
    let rows = server.rows.len();
    let deliveries = server.deliveries.len();
    assert!(matches!(
        replica::first_pull(store, key, server, 25),
        Err(Error::SyncGate(
            phi_core::sync::round::Gate::ReconfigurationRequired
        ))
    ));
    assert_eq!(
        count(store, "SELECT reconfiguration_required FROM sync_state"),
        1
    );
    // A local edit after the reset stays local: no round can start.
    tree(store, ops);
    let proof = fresh(store, key);
    let now = store.sync_session.observed_time();
    assert!(
        store
            .begin_sync_round(store.token(), domain(), &proof, key, now)
            .is_err()
    );
    assert_eq!(server.rows.len(), rows);
    assert_eq!(server.deliveries.len(), deliveries);
}

#[test]
fn reset_two_replicas_refuse_while_another_device_is_active_then_reset_the_account() {
    for limit in [1, 25] {
        let [fa, fb] = replicas([101, 102]);
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let ka = replica::initialize(&mut a, 131);
        let kb = replica::initialize(&mut b, 132);
        let mut server = Service::default();
        server.enroll(&[&device(&ka), &device(&kb)]);
        server.seed_profile(&a);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        let mut ops = Operations::default();
        tree(&mut a, &mut ops);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);

        // 1. Another device is active: typed `not_last_device`, nothing deleted.
        let before: Vec<_> = server.rows.keys().cloned().collect();
        assert_eq!(
            reset_refused(&mut a, &mut server, op(1)),
            ResetRefusal::NotLastDevice
        );
        assert_eq!(server.rows.keys().cloned().collect::<Vec<_>>(), before);
        assert_eq!(server.birthday_generation, 0);
        // Both replicas keep syncing to the strict fixed point.
        tree(&mut b, &mut ops);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        assert_eq!(bookmarks(&a), 4);
        let kept = bookmarks(&a);

        // 2. B is removed elsewhere (it keeps running with its old birthday).
        server.revoke(&device(&kb));
        a.stage_sync_cleanup(a.token(), op(2), registration(), Mode::ResetAccount)
            .unwrap();
        // The first answer is lost after the service purged the account.
        assert!(send_reset(&mut a, &mut server, op(2), false).is_none());
        assert!(server.rows.is_empty() && server.devices.is_empty() && !server.key_state);
        assert_eq!(server.birthday_generation, 1);
        drop(a);
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        assert!(a.require_sync_available().is_err());
        // The exact retry is answered from the emptied account: reset again.
        let ready = send_reset(&mut a, &mut server, op(2), true).unwrap();
        assert_eq!(ready.phase, Phase::Ready);
        finish_ready_cleanup(&mut a, op(2));
        let done = a.inspect_sync_cleanup(a.token(), op(2)).unwrap().unwrap();
        assert_eq!(done.phase, Phase::Complete);
        assert!(done.rotation.is_some());
        // Browsing data stays; sync identities, mappings and cursors do not.
        assert_eq!(bookmarks(&a), kept);
        for sql in [
            "SELECT count(*) FROM profile_mappings",
            "SELECT count(*) FROM space_mappings",
            "SELECT count(*) FROM sync_state",
            "SELECT count(*) FROM tab_rows WHERE row_kind IN(1,2) AND sync_uuid IS NOT NULL",
        ] {
            assert_eq!(count(&a, sql), 0, "{sql}");
        }

        // 3. The revoked device cannot repopulate the reset account.
        assert_stale_device_latches(&mut b, &kb, &mut server, &mut ops);
        assert!(server.rows.is_empty());
        // Set up sync again on B is an ordinary reconfiguration cleanup.
        cleanup_from(&mut b, op(3), registration(), Mode::Reconfigure);
        assert!(b.require_sync_available().is_ok());

        // 4. A delayed duplicate after a fresh enrollment changes nothing.
        server.enroll(&["fresh-device"]);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        let rows = server.rows.len();
        let (status, body) = server.reset(&reset::path(op(2)), &reset::body(&device(&ka)).unwrap());
        assert_eq!(
            reset::classify_exact(status, &body, op(2), &device(&ka)),
            reset::Response::DeviceNotFound
        );
        assert_eq!(server.rows.len(), rows);
        assert_eq!(server.devices.len(), 1);
    }
}

#[test]
fn reset_three_replicas_need_every_other_device_removed_before_the_reset() {
    let [fa, fb, fc] = replicas([111, 112, 113]);
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut lc = locking::AccountLock::acquire(&fc.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut cc = ControlStore::open(&mut lc, &fc.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let mut c = Store::open(&mut cc, &fc.path).unwrap();
    let ka = replica::initialize(&mut a, 141);
    let kb = replica::initialize(&mut b, 142);
    let kc = replica::initialize(&mut c, 143);
    let mut server = Service::default();
    server.enroll(&[&device(&ka), &device(&kb), &device(&kc)]);
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    tree(&mut c, &mut ops);
    replica::settle_all(
        &mut [&mut a, &mut b, &mut c],
        &[&ka, &kb, &kc],
        &[2, 0, 1],
        &mut server,
        &mut ops,
        25,
    );
    let rows = server.rows.len();
    assert_eq!(
        reset_refused(&mut a, &mut server, op(1)),
        ResetRefusal::NotLastDevice
    );
    server.revoke(&device(&kb));
    // One other device is still active.
    assert_eq!(
        reset_refused(&mut a, &mut server, op(2)),
        ResetRefusal::NotLastDevice
    );
    assert_eq!(server.rows.len(), rows);
    // A device the account no longer has active cannot reset a live account.
    assert_eq!(
        reset_refused(&mut b, &mut server, op(3)),
        ResetRefusal::DeviceNotFound
    );
    assert_eq!(server.rows.len(), rows);
    // The two remaining active replicas still converge strictly.
    tree(&mut a, &mut ops);
    replica::settle_all(
        &mut [&mut a, &mut c],
        &[&ka, &kc],
        &[1, 0],
        &mut server,
        &mut ops,
        1,
    );
    server.revoke(&device(&kc));
    a.stage_sync_cleanup(a.token(), op(4), registration(), Mode::ResetAccount)
        .unwrap();
    assert_eq!(
        send_reset(&mut a, &mut server, op(4), true).unwrap().phase,
        Phase::Ready
    );
    assert!(server.rows.is_empty());
    finish_ready_cleanup(&mut a, op(4));
    assert!(a.require_sync_available().is_ok());
    for (store, key) in [(&mut b, &kb), (&mut c, &kc)] {
        assert_stale_device_latches(store, key, &mut server, &mut ops);
    }
    assert!(server.rows.is_empty());
}

#[test]
fn account_deletion_three_replicas_seal_remove_keys_and_cannot_repopulate_the_purge() {
    use crate::data::account_deletion::{Phase as Deletion, RemovalResult};
    let [fa, fb, fc] = replicas([121, 122, 123]);
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut lc = locking::AccountLock::acquire(&fc.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut cc = ControlStore::open(&mut lc, &fc.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let mut c = Store::open(&mut cc, &fc.path).unwrap();
    let ka = replica::initialize(&mut a, 151);
    let kb = replica::initialize(&mut b, 152);
    let kc = replica::initialize(&mut c, 153);
    let mut server = Service::default();
    server.enroll(&[&device(&ka), &device(&kb), &device(&kc)]);
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    tree(&mut a, &mut ops);
    tree(&mut b, &mut ops);
    replica::settle_all(
        &mut [&mut a, &mut b, &mut c],
        &[&ka, &kb, &kc],
        &[0, 1, 2],
        &mut server,
        &mut ops,
        25,
    );
    assert_eq!(bookmarks(&c), 4);
    // A proof captured before the seal cannot start a round after it.
    let proof = fresh(&mut a, &ka);
    let deletion = op(9);
    let sealed = a.seal_account_deletion(a.token(), deletion).unwrap();
    assert_eq!(sealed.keys.identities, vec![ka.public_key().unwrap()]);
    let now = a.sync_session.observed_time();
    a.request_sync(a.token(), now, phi_core::sync::schedule::Demand::User)
        .unwrap();
    assert!(matches!(
        a.begin_sync_round(a.token(), domain(), &proof, &ka, now),
        Err(Error::AccountDeleted)
    ));
    assert!(matches!(
        a.require_sync_available(),
        Err(Error::AccountDeleted)
    ));
    // Fresh device authorization (and so every key use) shares the gate.
    assert!(matches!(
        a.issue_device_status(a.token(), registration()),
        Err(Error::AccountDeleted)
    ));
    // Native account deletion makes no revoke or reset call.
    assert_eq!(server.devices.len(), 3);
    let rows = server.rows.len();
    let removal = a.issue_account_key_removal(a.token(), deletion).unwrap();
    let done = a
        .finish_account_key_removal(
            removal,
            RemovalResult::State {
                reference: sealed.keys.reference.clone(),
                account_item_absent: true,
                absent_references: vec![],
            },
        )
        .unwrap();
    assert_eq!(done.phase, Deletion::KeysRemoved);
    assert_eq!(server.rows.len(), rows);
    // The orchestrator purges the account; the other devices are still running.
    assert!(server.purge() > 0);
    assert_eq!(
        server.purge(),
        0,
        "a purge of an empty account deletes zero rows"
    );
    for (store, key) in [(&mut b, &kb), (&mut c, &kc)] {
        assert_stale_device_latches(store, key, &mut server, &mut ops);
    }
    assert!(server.rows.is_empty() && server.devices.is_empty());
    drop(a);
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    assert_eq!(a.inspect_account_deletion(a.token()).unwrap(), Some(done));
    assert!(matches!(
        a.stage_sync_cleanup(a.token(), op(10), registration(), Mode::Reconfigure),
        Err(Error::AccountDeleted)
    ));
}

#[test]
fn reset_then_a_fresh_account_on_the_same_store_pairs_a_new_device_and_settles() {
    use crate::data::tests::cleanup_tests::{
        completion_tests::finish_ready_cleanup_keyed, reenrollment_tests as fresh_account,
    };
    for limit in [1, 25] {
        let [fa, fb, fc] = replicas([171, 172, 173]);
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut lc = locking::AccountLock::acquire(&fc.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut cc = ControlStore::open(&mut lc, &fc.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let ka = replica::initialize(&mut a, 181);
        let kb = replica::initialize(&mut b, 182);
        let mut server = Service::default();
        server.enroll(&[&device(&ka), &device(&kb)]);
        server.seed_profile(&a);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        let mut ops = Operations::default();
        tree(&mut a, &mut ops);
        tree(&mut b, &mut ops);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        let old_ids: Vec<Vec<u8>> =
            a.db.prepare("SELECT sync_uuid FROM tab_rows WHERE sync_uuid IS NOT NULL ORDER BY 1")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
        assert_eq!(old_ids.len(), 4);

        // Last-device reset of the old account.
        server.revoke(&device(&kb));
        a.stage_sync_cleanup(a.token(), op(1), registration(), Mode::ResetAccount)
            .unwrap();
        assert_eq!(
            send_reset(&mut a, &mut server, op(1), true).unwrap().phase,
            Phase::Ready
        );
        let (_, rotated) = finish_ready_cleanup_keyed(&mut a, op(1));
        let ka2 = rotated.unwrap();
        assert!(server.rows.is_empty());

        // The same store sets up a fresh account with the rotated key.
        let (draft, code) =
            phi_core::keys::bootstrap::Draft::generate(ka2.public_key().unwrap()).unwrap();
        fresh_account::bootstrap_again(&mut a, &draft);
        server.enroll(&[&device(&ka2)]);
        fresh_account::enroll_again(&mut a, &ka2, &draft, code.expose());
        server.seed_profile(&a);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        // A second device pairs with the fresh account.
        let mut c = Store::open(&mut cc, &fc.path).unwrap();
        let kc = replica::initialize(&mut c, 183);
        server.enroll(&[&device(&kc)]);
        let first = server.deliveries.len();
        tree(&mut c, &mut ops);
        replica::settle_all(
            &mut [&mut a, &mut c],
            &[&ka2, &kc],
            &[0, 1],
            &mut server,
            &mut ops,
            limit,
        );
        // A's kept browsing rows reached the fresh account under new identities;
        // no pre-reset identity or device appears in it.
        assert_eq!(bookmarks(&c), 6);
        let new_ids: Vec<Vec<u8>> =
            a.db.prepare("SELECT sync_uuid FROM tab_rows WHERE sync_uuid IS NOT NULL")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
        assert_eq!(new_ids.len(), 6);
        assert!(new_ids.iter().all(|id| !old_ids.contains(id)));
        assert!(
            server.deliveries[first..]
                .iter()
                .all(|d| d.device == device(&ka2) || d.device == device(&kc))
        );
        assert!(!server.devices.contains_key(&device(&ka)));
        // The stale old device still cannot write into the new account.
        assert_stale_device_latches(&mut b, &kb, &mut server, &mut ops);
    }
}
