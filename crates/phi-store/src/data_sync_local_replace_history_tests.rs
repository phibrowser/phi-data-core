//! PHI-1716 admission over earlier history (owner decisions 2026-10-31, owner
//! may override): history a completed cleanup retired, completed local history
//! and the joining enrollment do not refuse "Use your account's data".
use super::*;
use crate::data::cleanup::{Mode, Phase, RevokeResult};
use crate::data::registration::StatusResult;
use crate::data::tests::cleanup_tests::completion_tests::{
    artifacts, begin_pair, finish_ready_cleanup_keyed, pair, rotate,
};
use crate::data::tests::cleanup_tests::{device as device_status, quiesce};
use phi_core::keys::reset;

fn device(key: &DevicePrivateKey) -> String {
    key.public_key().unwrap().id()
}
fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}
fn refusal(store: &mut Store<'_, '_>, op: u8) -> Option<String> {
    store
        .replace_local_data(
            store.token(),
            OperationId::from_bytes([op; 16]),
            &BTreeSet::new(),
        )
        .err()
        .map(|e| e.to_string())
}
fn refused(reason: ReplaceRefusal) -> Option<String> {
    Some(Error::LocalReplaceRefused(reason).to_string())
}
/// Local content for a store whose pairing fixture inventories only Default.
fn local_content(store: &mut Store<'_, '_>, ops: &mut Operations) {
    tree(store, ops);
    command(
        store,
        ops,
        Command::EditRules(phi_core::rules::Request {
            creates: vec![phi_core::rules::Create {
                content: phi_core::rules::Content {
                    host: "old-local.test".into(),
                    path: None,
                    ask: false,
                },
                target: phi_core::rules::Target::Incognito,
                index: None,
            }],
            ..Default::default()
        }),
    );
    let generation = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .generation;
    command(
        store,
        ops,
        Command::CreatePins(pins::Create {
            owner: pins::Owner::App,
            scope_generation: generation,
            entries: vec![pins::NewPin {
                panes: Vec::new(),
                title: "old local pin".into(),
                url: phi_core::bookmarks::creation::UrlInput::Serialized(
                    "https://old-local.test/pin".into(),
                ),
                partner: None,
                layout: None,
            }],
            index: Some(0),
        }),
    );
}
fn delete_one_pin(store: &mut Store<'_, '_>, ops: &mut Operations) {
    let (pin, kind, id): (String, i64, String) = store
        .db
        .query_row(
            "SELECT local_id,pin_owner_kind,pin_owner_id FROM tab_rows WHERE row_kind=3 AND pin_dormant=0 AND title='old local pin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    let owner = match kind {
        0 => pins::Owner::App,
        1 => pins::Owner::Profile(LocalProfileId::new(id).unwrap()),
        other => panic!("owner kind {other}"),
    };
    let generation = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .generation;
    let outcome = command(
        store,
        ops,
        Command::DeletePin(pins::Delete {
            only_this_pane: false,
            id: LocalTabId::new(pin).unwrap(),
            owner,
            scope_generation: generation,
        }),
    );
    assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
}
/// No live replace-relevant row survives: Spaces, rules, Pins, non-root
/// bookmarks. The one Space is the fresh default Space of a new device (owner
/// decision of 2026-11-22).
fn assert_purged(db: &Connection) {
    assert_eq!(
        count(
            db,
            "SELECT count(*) FROM spaces s JOIN space_local_state l ON l.local_id=s.local_id WHERE s.local_id='default-space' AND s.name='Default' AND l.intent IS NULL"
        ),
        1
    );
    for sql in [
        "SELECT count(*) FROM spaces WHERE local_id<>'default-space'",
        "SELECT count(*) FROM url_rules",
        "SELECT count(*) FROM tab_rows WHERE row_kind=3",
        "SELECT count(*) FROM tab_rows WHERE row_kind IN (1,2) AND local_id NOT IN (SELECT root_id FROM bookmark_roots)",
        "SELECT count(*) FROM entity_cursors",
    ] {
        assert_eq!(count(db, sql), 0, "{sql}");
    }
}

fn delete_one_bookmark(store: &mut Store<'_, '_>, ops: &mut Operations) {
    let bookmark: String = store
        .db
        .query_row(
            "SELECT local_id FROM tab_rows WHERE row_kind=1 AND profile_id='Default' AND space_ref_kind=0 LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let deleted = command(
        store,
        ops,
        Command::DeleteBookmarks(phi_core::bookmarks::deletion::DeleteRequest {
            selection: phi_core::bookmarks::movement::Selection::new(vec![
                LocalTabId::new(bookmark).unwrap(),
            ])
            .unwrap(),
            owner: phi_core::bookmarks::movement::Owner {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                space: phi_core::commands::SpaceRef::Default,
            },
        }),
    );
    assert!(matches!(deleted, Outcome::Changed(_)), "{deleted:?}");
}
/// Change the Pin scope to Profile; returns the pending command's revision.
fn change_scope(store: &mut Store<'_, '_>) -> (OperationId, StoreRevision) {
    let change = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([0x51; 16]),
        expected_revision: None,
        command: Command::ChangePinScope(phi_core::pins::scope::ChangeScope {
            source: phi_core::pins::Scope::App,
            target: phi_core::pins::Scope::Profile,
            generation: phi_core::ids::Generation::new(0).unwrap(),
            preferred_profile: Some(LocalProfileId::new("Default".into()).unwrap()),
            preferred_space: None,
        }),
    };
    let revision = store
        .execute_at(
            store.token(),
            &change,
            LocalTimestamp::from_unix_milliseconds(2_000_000),
        )
        .unwrap()
        .revision();
    (change.operation, revision)
}

#[test]
fn completed_local_deletion_and_scope_history_does_not_refuse_and_pairing_follows() {
    // Case 0: local Pin and Bookmark deletions (kind 24 and the Pin's
    // never-published deletion marker). Case 1: a completed local Pin scope
    // conversion (kind 31). Case 2: the same choice still pending, which was
    // pending work until M5 slice S6c and is now dropped locally by the
    // replace (the account's scope setting arrives with the account's data).
    for case in 0..3 {
        let fx = store_fixture(216, true);
        let mut lock = locking::AccountLock::acquire(&fx.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fx.identity).unwrap();
        let mut store = Store::open(&mut control, &fx.path).unwrap();
        let mut ops = Operations::default();
        populate(&mut store, &mut ops, true);
        let expected_kinds = if case == 0 {
            delete_one_pin(&mut store, &mut ops);
            // A never-published Bookmark's deletion leaves no journal.
            delete_one_bookmark(&mut store, &mut ops);
            vec![24]
        } else if case == 2 {
            change_scope(&mut store);
            vec![]
        } else {
            let (transition, revision) = change_scope(&mut store);
            let apply = Request {
                store: store.token.store,
                operation: OperationId::from_bytes([0x52; 16]),
                expected_revision: None,
                command: Command::ApplyPinScope(phi_core::pins::scope::ApplyScope {
                    transition,
                    desired_revision: revision,
                }),
            };
            assert!(matches!(
                store
                    .execute_at(
                        store.token(),
                        &apply,
                        LocalTimestamp::from_unix_milliseconds(2_000_001),
                    )
                    .unwrap(),
                Outcome::Changed(_)
            ));
            vec![31]
        };
        let kinds: Vec<i64> = store
            .db
            .prepare("SELECT DISTINCT kind FROM lifecycle_journals ORDER BY kind")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(kinds, expected_kinds, "case {case}");
        let history = journals(&store.db);
        let scope = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        let receipt = store
            .replace_local_data(store.token(), replace_op(), &deleting())
            .unwrap();
        assert_eq!(
            (receipt.enrollment_epoch, receipt.device.clone()),
            (0, None)
        );
        // Case 1: the dormant App copy and one live copy per Profile.
        assert_eq!(receipt.purged.pins.len(), [0, 3, 1][case], "case {case}");
        // The history stays as it was; the scope registers keep their values,
        // except that a pending choice is dropped: the register is back at
        // the actual scope at the next generation, and the Pin scope setting
        // is a derived seed of that scope that nothing publishes.
        assert_eq!(journals(&store.db), history);
        let after = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        if case == 2 {
            assert!(scope.pending.is_some());
            assert_eq!(
                (
                    after.actual,
                    after.desired,
                    after.pending,
                    after.generation.get()
                ),
                (scope.actual, scope.actual, None, scope.generation.get() + 1)
            );
            assert_eq!(Some(after.desired_revision.get()), receipt.revision);
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT text_value||'|'||stamp||'|'||adoption_state||'|'||(pending_intent IS NULL) FROM setting_values WHERE key='PhiPinnedTabScope'",
                        [],
                        |r| r.get::<_, String>(0)
                    )
                    .unwrap(),
                format!(
                    "{}|0|0|1",
                    crate::data::settings::pin_scope::name(scope.actual)
                )
            );
        } else {
            assert_eq!(after, scope);
        }
        assert_purged(&store.db);
        // Mount accepts the result, and the setup that follows completes.
        drop(store);
        let mut store = Store::open(&mut control, &fx.path).unwrap();
        let (private, proof, ark) = join(&mut store, 101);
        let private = pairing_completion_tests::prepare_joined(
            &mut store,
            Default::default(),
            private,
            &proof,
            &ark,
        );
        store
            .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
            .unwrap();
        drop(store);
        let mut store = Store::open(&mut control, &fx.path).unwrap();
        assert_eq!(
            store
                .inspect_local_replace(store.token(), replace_op())
                .unwrap(),
            Some(receipt)
        );
        assert!(store.require_sync_available().is_ok());
        assert_eq!(
            refusal(&mut store, 0x31),
            refused(ReplaceRefusal::SyncHistory)
        );
    }
}

#[test]
fn replace_after_device_removal_admits_before_and_after_rejoining_and_pairing_follows() {
    use phi_core::keys::bootstrap::{AccountEnvelope, KDF_VERSION};
    use registration::{EnvelopeResult, RegisterResult, recovery::AccountResult};
    for rejoin_first in [false, true] {
        let fx = store_fixture(217, false);
        let mut lock = locking::AccountLock::acquire(&fx.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fx.identity).unwrap();
        let mut store = Store::open(&mut control, &fx.path).unwrap();
        let mut ops = Operations::default();
        let (private, draft, code) = registration_tests::prepare(&mut store);
        store
            .confirm_bootstrap_recovery(
                store.token(),
                registration_tests::bootstrap(),
                code.expose(),
                &private,
            )
            .unwrap();
        let (proof, ark) = registration_tests::authorize(&mut store, &draft, &private);
        pair(
            &mut store,
            &private,
            &proof,
            &ark,
            OperationId::from_bytes([21; 16]),
            OperationId::from_bytes([229; 16]),
        );
        local_content(&mut store, &mut ops);
        assert_eq!(
            refusal(&mut store, 0x30),
            refused(ReplaceRefusal::SyncHistory)
        );
        // "Remove this device": revoke, retirement, artifacts, linked rotation.
        let cleanup = OperationId::from_bytes([233; 16]);
        let registration = OperationId::from_bytes([191; 16]);
        store
            .stage_sync_cleanup(store.token(), cleanup, registration, Mode::RemoveDevice)
            .unwrap();
        // Staged: the store is still paired.
        assert_eq!(
            refusal(&mut store, 0x30),
            refused(ReplaceRefusal::SyncHistory)
        );
        let a = store.issue_cleanup_revoke(store.token(), cleanup).unwrap();
        store
            .finish_test_cleanup_revoke(a, RevokeResult::Acknowledged)
            .unwrap();
        quiesce(&mut store, cleanup);
        store
            .retire_local_sync_metadata(store.token(), cleanup)
            .unwrap();
        // Retired but not complete: no sync state remains, the cleanup refuses.
        assert_eq!(
            refusal(&mut store, 0x30),
            refused(ReplaceRefusal::LifecycleHistory)
        );
        artifacts(&mut store, cleanup);
        let r = store
            .stage_cleanup_rotation(store.token(), cleanup)
            .unwrap();
        let current = rotate(&mut store, &r);
        store.complete_sync_cleanup(store.token(), cleanup).unwrap();
        assert_eq!(
            store
                .inspect_sync_cleanup(store.token(), cleanup)
                .unwrap()
                .unwrap()
                .phase,
            Phase::Complete
        );
        // The browsing rows stayed through the cleanup.
        assert!(count(&store.db, "SELECT count(*) FROM url_rules") > 0);
        let replace = |store: &mut Store<'_, '_>| {
            let history = journals(&store.db);
            let receipt = store
                .replace_local_data(store.token(), replace_op(), &BTreeSet::new())
                .unwrap();
            assert_eq!(journals(&store.db), history);
            assert_purged(&store.db);
            receipt
        };
        let mut receipt = None;
        if !rejoin_first {
            // Between the cleanup and the next join: no joining enrollment.
            let r = replace(&mut store);
            assert_eq!((r.enrollment_epoch, r.device.clone()), (0, None));
            receipt = Some(r);
            drop(store);
            store = Store::open(&mut control, &fx.path).unwrap();
        }
        // Rejoin the same account by recovery at a later epoch.
        let reg = OperationId::from_bytes([234; 16]);
        let account = AccountEnvelope {
            kdf_version: KDF_VERSION.into(),
            salt: draft.salt().to_vec(),
            recovery_envelope: draft.recovery_envelope().to_vec(),
        };
        let a = store
            .issue_recovery_account(
                store.token(),
                reg,
                &current.public_key().unwrap(),
                "device",
                "mac",
            )
            .unwrap();
        store
            .finish_recovery_account(a, AccountResult::Account(&account))
            .unwrap();
        let joined = store
            .confirm_recovery_registration(store.token(), reg, code.expose(), &current)
            .unwrap();
        let a = store.issue_device_status(store.token(), reg).unwrap();
        store
            .finish_device_status(a, StatusResult::Devices(&[]))
            .unwrap();
        let a = store.issue_device_registration(store.token(), reg).unwrap();
        let envelope = a.envelope().to_vec();
        store
            .finish_device_registration(a, RegisterResult::Acknowledged)
            .unwrap();
        let a = store.issue_device_status(store.token(), reg).unwrap();
        store
            .finish_device_status(
                a,
                StatusResult::Devices(&[device_status(&current.public_key().unwrap(), "active")]),
            )
            .unwrap();
        let a = store.issue_device_envelope(store.token(), reg).unwrap();
        let (new_proof, new_ark) = store
            .finish_device_envelope(a, EnvelopeResult::Envelope(&envelope), &current)
            .unwrap()
            .unwrap();
        let receipt = match receipt {
            Some(r) => r,
            None => {
                // Joined, not paired (native ordering): the receipt names the
                // joining enrollment, above the epoch the cleanup closed.
                let r = replace(&mut store);
                assert_eq!(r.enrollment_epoch, joined.enrollment_epoch);
                assert!(r.enrollment_epoch > closed_epoch(&store));
                assert_eq!(r.device, Some(current.public_key().unwrap()));
                r
            }
        };
        // A pairing in progress above the closed epoch refuses.
        begin_pair(
            &mut store,
            &current,
            &new_proof,
            &new_ark,
            OperationId::from_bytes([235; 16]),
            OperationId::from_bytes([236; 16]),
        );
        let before = fx.scan();
        assert_eq!(
            refusal(&mut store, 0x31),
            refused(ReplaceRefusal::LifecycleHistory)
        );
        assert_eq!(fx.scan(), before);
        let paired = store
            .complete_pairing(store.token(), OperationId::from_bytes([236; 16]), &current)
            .unwrap();
        drop(store);
        let mut store = Store::open(&mut control, &fx.path).unwrap();
        assert_eq!(
            store
                .complete_pairing(store.token(), OperationId::from_bytes([236; 16]), &current)
                .unwrap(),
            paired
        );
        assert_eq!(
            store
                .inspect_local_replace(store.token(), replace_op())
                .unwrap(),
            Some(receipt)
        );
        assert!(store.require_sync_available().is_ok());
        assert_eq!(
            refusal(&mut store, 0x31),
            refused(ReplaceRefusal::SyncHistory)
        );
    }
}

#[test]
fn replace_after_a_completed_reset_then_a_fresh_bootstrap_pairs_and_settles() {
    for limit in [1, 25] {
        let fa = store_fixture(218, false);
        let fb = store_fixture(219, false);
        let fc = store_fixture(220, false);
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut lc = locking::AccountLock::acquire(&fc.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut cc = ControlStore::open(&mut lc, &fc.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let ka = replica::initialize(&mut a, 251);
        let kb = replica::initialize(&mut b, 252);
        let mut server = Service::default();
        server.enroll(&[&device(&ka), &device(&kb)]);
        server.seed_profile(&a);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        let mut ops = Operations::default();
        local_content(&mut a, &mut ops);
        tree(&mut b, &mut ops);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        // A deletes a published Pin, so sync deletion history exists too.
        delete_one_pin(&mut a, &mut ops);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);

        // Last-device reset (PHI-1797): the account is purged, A keeps its rows.
        server.revoke(&device(&kb));
        let cleanup = OperationId::from_bytes([0x5f; 16]);
        a.stage_sync_cleanup(
            a.token(),
            cleanup,
            OperationId::from_bytes([191; 16]),
            Mode::ResetAccount,
        )
        .unwrap();
        let attempt = a.issue_cleanup_reset(a.token(), cleanup).unwrap();
        let c = attempt.cleanup().clone();
        let (status, body) = server.reset(
            &reset::path(c.operation),
            &reset::body(&c.device.id()).unwrap(),
        );
        let answer = reset::classify_exact(status, &body, c.operation, &c.device.id());
        assert_eq!(
            a.finish_cleanup_reset(attempt, &answer).unwrap().phase,
            Phase::Ready
        );
        let (_, rotated) = finish_ready_cleanup_keyed(&mut a, cleanup);
        let ka2 = rotated.unwrap();
        assert!(server.rows.is_empty());
        let child = closed_epoch(&a);

        // R-1: one fresh bootstrap at the child's epoch + 1, then join.
        let (draft, code) =
            phi_core::keys::bootstrap::Draft::generate(ka2.public_key().unwrap()).unwrap();
        fresh_account::bootstrap_again(&mut a, &draft);
        server.enroll(&[&device(&ka2)]);
        a.stage_bootstrap_registration(
            a.token(),
            FRESH.registration,
            FRESH.bootstrap,
            "Synthetic 设备",
            "mac",
        )
        .unwrap();
        a.confirm_bootstrap_recovery(a.token(), FRESH.bootstrap, code.expose(), &ka2)
            .unwrap();
        let (proof, ark) =
            registration_tests::authorize_at(&mut a, &draft, &ka2, FRESH.registration);
        // "Use your account's data" on the joined, unpaired store.
        let history = journals(&a.db);
        let receipt = a
            .replace_local_data(a.token(), replace_op(), &BTreeSet::new())
            .unwrap();
        assert_eq!(receipt.enrollment_epoch, child + 1);
        assert_eq!(receipt.device, Some(ka2.public_key().unwrap()));
        assert_eq!(journals(&a.db), history);
        assert!(!receipt.purged.bookmarks.is_empty() && !receipt.purged.rules.is_empty());
        assert_purged(&a.db);
        pair(&mut a, &ka2, &proof, &ark, FRESH.domain, FRESH.pairing);
        server.seed_profile(&a);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        // A second device holds the fresh account's data.
        let mut c = Store::open(&mut cc, &fc.path).unwrap();
        let kc = replica::initialize(&mut c, 253);
        server.enroll(&[&device(&kc)]);
        tree(&mut c, &mut ops);
        let first = server.deliveries.len();
        replica::settle_all(
            &mut [&mut a, &mut c],
            &[&ka2, &kc],
            &[0, 1],
            &mut server,
            &mut ops,
            limit,
        );
        assert_eq!(replica::projection(&a), replica::projection(&c));
        // A published none of its pre-replace rows into the fresh account.
        assert!(server.entities(commits::Kind::UrlRule).is_empty());
        assert!(server.entities(commits::Kind::Pin).is_empty());
        for store in [&a, &c] {
            for local in receipt.purged.bookmarks.iter().chain(&receipt.purged.pins) {
                assert!(
                    !store
                        .db
                        .query_row(
                            "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                            [local],
                            |r| r.get::<_, bool>(0)
                        )
                        .unwrap()
                );
            }
            for local in &receipt.purged.rules {
                assert!(
                    !store
                        .db
                        .query_row(
                            "SELECT EXISTS(SELECT 1 FROM url_rules WHERE local_id=?)",
                            [local],
                            |r| r.get::<_, bool>(0)
                        )
                        .unwrap()
                );
            }
        }
        for store in [&a, &c] {
            assert_eq!(
                count(
                    &store.db,
                    "SELECT count(*) FROM tab_rows WHERE title LIKE 'old %' OR url LIKE '%old-local%'"
                ),
                0
            );
            assert_eq!(
                count(
                    &store.db,
                    "SELECT count(*) FROM url_rules WHERE host='old-local.test'"
                ),
                0
            );
        }
        assert!(
            server.deliveries[first..]
                .iter()
                .all(|d| d.device == device(&ka2) || d.device == device(&kc))
        );
        drop(a);
        let a = Store::open(&mut ca, &fa.path).unwrap();
        assert_eq!(
            a.inspect_local_replace(a.token(), replace_op()).unwrap(),
            Some(receipt)
        );
    }
}
/// The epoch the completed cleanup closed: its rotation child's.
fn closed_epoch(store: &Store<'_, '_>) -> i64 {
    count(
        &store.db,
        "SELECT max(enrollment_epoch) FROM lifecycle_journals WHERE kind=9 AND stage=7",
    )
}

/// R-g7-1 currency by lifecycle order (acceptor's ruling 2026-11-04, owner may
/// override): a completed last-device reset, then a local scope conversion,
/// the fresh bootstrap, "Use your account's data" and pairing into a fresh
/// account whose scope register is a stamp-zero "app" seed. The replace is
/// newer than the completed cleanup, so A's derived "profile" seed (which
/// encodes larger) yields: the account keeps "app", C never converts and A
/// converts back through the remote-choice path. Before the replace the cleanup
/// is the newest event and seeds keep native ties; a legacy format-1 receipt is
/// unordered and does not govern once a cleanup has completed.
#[test]
fn replace_after_a_completed_cleanup_lets_the_account_scope_win_at_a_tie() {
    let limit = 25;
    let fa = store_fixture(221, false);
    let fb = store_fixture(222, false);
    let fc = store_fixture(223, false);
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut lc = locking::AccountLock::acquire(&fc.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut cc = ControlStore::open(&mut lc, &fc.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let ka = replica::initialize(&mut a, 241);
    let kb = replica::initialize(&mut b, 242);
    let mut server = Service::default();
    server.enroll(&[&device(&ka), &device(&kb)]);
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    local_content(&mut a, &mut ops);
    tree(&mut b, &mut ops);
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
    // Last-device reset (PHI-1797).
    server.revoke(&device(&kb));
    let cleanup = OperationId::from_bytes([0x6f; 16]);
    a.stage_sync_cleanup(
        a.token(),
        cleanup,
        OperationId::from_bytes([191; 16]),
        Mode::ResetAccount,
    )
    .unwrap();
    let attempt = a.issue_cleanup_reset(a.token(), cleanup).unwrap();
    let c = attempt.cleanup().clone();
    let (status, body) = server.reset(
        &reset::path(c.operation),
        &reset::body(&c.device.id()).unwrap(),
    );
    let answer = reset::classify_exact(status, &body, c.operation, &c.device.id());
    assert_eq!(
        a.finish_cleanup_reset(attempt, &answer).unwrap().phase,
        Phase::Ready
    );
    let (_, rotated) = finish_ready_cleanup_keyed(&mut a, cleanup);
    let ka2 = rotated.unwrap();
    assert!(server.rows.is_empty());
    // A local whole-scope conversion App -> Profile (stamped core edit).
    let (transition, desired) = change_scope(&mut a);
    let applied = a
        .execute_at(
            a.token(),
            &Request {
                store: a.token.store,
                operation: OperationId::from_bytes([0x52; 16]),
                expected_revision: None,
                command: Command::ApplyPinScope(phi_core::pins::scope::ApplyScope {
                    transition,
                    desired_revision: desired,
                }),
            },
            LocalTimestamp::from_unix_milliseconds(2_000_000),
        )
        .unwrap();
    assert!(matches!(applied, Outcome::Changed(_)), "{applied:?}");
    let yields = |s: &Store<'_, '_>| crate::data::local_replace::seeds_yield(&s.db).unwrap();
    assert!(
        !yields(&a),
        "no replace: the completed cleanup is the newest event"
    );
    let (draft, code) =
        phi_core::keys::bootstrap::Draft::generate(ka2.public_key().unwrap()).unwrap();
    fresh_account::bootstrap_again(&mut a, &draft);
    server.enroll(&[&device(&ka2)]);
    a.stage_bootstrap_registration(
        a.token(),
        FRESH.registration,
        FRESH.bootstrap,
        "Synthetic 设备",
        "mac",
    )
    .unwrap();
    a.confirm_bootstrap_recovery(a.token(), FRESH.bootstrap, code.expose(), &ka2)
        .unwrap();
    let (proof, ark) = registration_tests::authorize_at(&mut a, &draft, &ka2, FRESH.registration);
    let receipt = a
        .replace_local_data(a.token(), replace_op(), &BTreeSet::new())
        .unwrap();
    let retired: i64 = count(
        &a.db,
        "SELECT max(expected_revision) FROM lifecycle_journals WHERE kind=10 AND stage=11",
    );
    assert!(receipt.revision.unwrap() > retired);
    assert!(
        yields(&a),
        "the replace is newer than the completed cleanup"
    );
    {
        // The legacy unordered shape does not govern once a cleanup completed.
        let tx = a.db.unchecked_transaction().unwrap();
        crate::data::local_replace::downgrade_to_v1(&tx, replace_op());
        assert!(!crate::data::local_replace::seeds_yield(&tx).unwrap());
        tx.rollback().unwrap();
    }
    assert!(yields(&a));
    let seed: (String, i64, i64) = a
        .db
        .query_row(
            "SELECT text_value,stamp,adoption_state FROM setting_values WHERE key='PhiPinnedTabScope'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(seed, ("profile".into(), 0, 0));
    pair(&mut a, &ka2, &proof, &ark, FRESH.domain, FRESH.pairing);
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    // C holds the fresh account and its stamp-zero "app" scope seed.
    let mut c = Store::open(&mut cc, &fc.path).unwrap();
    let kc = replica::initialize(&mut c, 243);
    server.enroll(&[&device(&kc)]);
    tree(&mut c, &mut ops);
    replica::settle_all(&mut [&mut c], &[&kc], &[0], &mut server, &mut ops, limit);
    let account = |server: &Service| {
        let entities = server.entities(commits::Kind::Settings);
        assert_eq!(entities.len(), 1);
        entities[0].clone()
    };
    let before = account(&server);
    let c_before = c.inspect_pin_scope(c.token()).unwrap().unwrap();
    replica::settle_all(
        &mut [&mut a, &mut c],
        &[&ka2, &kc],
        &[0, 1],
        &mut server,
        &mut ops,
        limit,
    );
    assert_eq!(account(&server), before, "A published nothing");
    let c_after = c.inspect_pin_scope(c.token()).unwrap().unwrap();
    assert_eq!(c_after, c_before, "C did not convert");
    let a_scope = a.inspect_pin_scope(a.token()).unwrap().unwrap();
    assert_eq!(
        (a_scope.actual, a_scope.desired, a_scope.pending.is_none()),
        (phi_core::pins::Scope::App, phi_core::pins::Scope::App, true)
    );
    let adopted: (String, i64, i64) = a
        .db
        .query_row(
            "SELECT text_value,stamp,adoption_state FROM setting_values WHERE key='PhiPinnedTabScope'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(adopted, ("app".into(), 0, 2));
    assert_eq!(
        count(
            &a.db,
            "SELECT count(*) FROM lifecycle_journals WHERE kind=33"
        ),
        1,
        "A followed through the remote-choice path"
    );
}
