use super::pairing_key_tests::confirm_registry;
use super::pairing_preview_tests::setup;
use super::*;
use pairing::native_profiles::{Effect, Names, NamesAttempt, Outcome, Stage};
use pairing_review::{Choices, NativeProfile};
use phi_core::{
    ids::ProfileUuid,
    keys::{DevicePrivateKey, SymmetricKey},
    pairing::profiles,
};
#[path = "data_pairing_native_identity_tests.rs"]
mod identity_tests;

struct ReviewContext {
    private: DevicePrivateKey,
    proof: registration::DeviceAuthorization,
    rows: Vec<(ProfileUuid, Vec<u8>)>,
}
impl ReviewContext {
    fn confirm(&self, store: &mut Store<'_, '_>, now: u64) -> pairing_review::Confirmation {
        let mut choices = Choices::default();
        choices
            .remotes
            .insert(self.rows[1].0.clone(), profiles::RemoteChoice::CreateLocal);
        confirm_registry(
            store,
            &self.proof,
            &self.private,
            &self.rows,
            now,
            &native(),
            choices,
        )
    }
}

fn parent() -> OperationId {
    OperationId::from_bytes([221; 16])
}
fn native() -> Vec<NativeProfile> {
    vec![NativeProfile {
        id: LocalProfileId::new("Default".into()).unwrap(),
        name: "Local".into(),
        device_only: false,
    }]
}
fn names() -> Names {
    Names {
        native: native(),
        unavailable: std::iter::once(true)
            .chain(std::iter::repeat_n(false, 50))
            .collect(),
    }
}
fn ready_names(store: &mut Store<'_, '_>) -> NamesAttempt {
    ready_with_context(store).0
}

#[test]
fn cleanup_waits_for_pending_native_creation_and_preserves_its_terminal_receipt() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let a = ready_names(&mut store);
    let effect = store.finish_pairing_profile_names(a, names()).unwrap();
    let create = store
        .issue_pairing_profile_create(store.token(), effect.effect)
        .unwrap();
    let op = OperationId::from_bytes([233; 16]);
    store
        .stage_sync_cleanup(
            store.token(),
            op,
            OperationId::from_bytes([191; 16]),
            cleanup::Mode::Reconfigure,
        )
        .unwrap();
    cleanup_tests::quiesce(&mut store, op);
    let before = f.scan();
    // The admission read of a new cleanup (finding V8) gives the same answer.
    assert_eq!(
        store.require_sync_cleanup_admissible(store.token()),
        Err(Error::CleanupPendingNativeEffects)
    );
    assert_eq!(
        store.retire_local_sync_metadata(store.token(), op),
        Err(Error::CleanupPendingNativeEffects)
    );
    assert_eq!(f.scan(), before);
    assert!(
        store
            .finish_pairing_profile_effect(
                create,
                Outcome::Created(LocalProfileId::new("created".into()).unwrap())
            )
            .is_err()
    );
    let lookup = store
        .issue_pairing_profile_lookup(store.token(), effect.effect)
        .unwrap();
    let completed = store
        .finish_pairing_profile_effect(
            lookup,
            Outcome::Created(LocalProfileId::new("created".into()).unwrap()),
        )
        .unwrap();
    cleanup_tests::quiesce(&mut store, op);
    store.retire_local_sync_metadata(store.token(), op).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let lookup = store
        .issue_pairing_profile_lookup(store.token(), effect.effect)
        .unwrap();
    assert_eq!(
        store
            .finish_pairing_profile_effect(
                lookup,
                Outcome::Created(LocalProfileId::new("created".into()).unwrap())
            )
            .unwrap(),
        completed
    );
    assert!(
        store
            .issue_pairing_profile_create(store.token(), effect.effect)
            .is_err()
    );
}
fn ready_with_context(store: &mut Store<'_, '_>) -> (NamesAttempt, ReviewContext) {
    ready_with_count(store, 2)
}
fn ready_with_count(store: &mut Store<'_, '_>, count: usize) -> (NamesAttempt, ReviewContext) {
    let (private, _, proof, ark) = setup(store);
    ready_for(store, count, private, proof, ark)
}
fn ready_for(
    store: &mut Store<'_, '_>,
    count: usize,
    private: DevicePrivateKey,
    proof: registration::DeviceAuthorization,
    ark: SymmetricKey,
) -> (NamesAttempt, ReviewContext) {
    let rows: Vec<_> = [("default", true), ("other", false), ("third", false)]
        .into_iter()
        .take(count)
        .map(|(id, default)| {
            (
                ProfileUuid::new(id.into()).unwrap(),
                phi_core::keys::profiles::seal(
                    &SymmetricKey::from_bytes(&[39; 32]).unwrap(),
                    "Local",
                    Some(default),
                    &ark,
                )
                .unwrap(),
            )
        })
        .collect();
    let mut choices = Choices::default();
    for (remote, _) in &rows[1..] {
        choices
            .remotes
            .insert(remote.clone(), profiles::RemoteChoice::CreateLocal);
    }
    let c = confirm_registry(store, &proof, &private, &rows, 0, &native(), choices);
    let op = store
        .begin_pairing_keys(store.token(), parent(), &c, &private, 2)
        .unwrap();
    assert!(
        store
            .issue_pairing_profile_names(store.token(), parent(), 1, "Profile")
            .is_err()
    );
    for (i, (_, cipher)) in rows.iter().enumerate().skip(1) {
        let child = op.profile_step(i).unwrap().key_operation;
        let a = store.issue_key_read(store.token(), child, &proof).unwrap();
        store
            .finish_key_read(a, key_effects::ReadResult::Envelope(cipher), &private)
            .unwrap();
    }
    let attempt = store
        .issue_pairing_profile_names(store.token(), parent(), 1, "Profile")
        .unwrap();
    (
        attempt,
        ReviewContext {
            private,
            proof,
            rows,
        },
    )
}

#[test]
fn parallel_name_queries_must_observe_each_others_core_reservations() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (a, _) = ready_with_count(&mut store, 3);
    assert_eq!(&a.candidates()[..3], &["Local", "Local (2)", "Local (3)"]);
    assert!(a.reserved_names().is_empty());
    let b = store
        .issue_pairing_profile_names(store.token(), parent(), 2, "Profile")
        .unwrap();
    store.finish_pairing_profile_names(a, names()).unwrap();
    let before = f.scan();
    assert!(store.finish_pairing_profile_names(b, names()).is_err());
    assert_eq!(f.scan(), before);
    let b = store
        .issue_pairing_profile_names(store.token(), parent(), 2, "Profile")
        .unwrap();
    assert_eq!(b.reserved_names(), &["Local (2)"]);
    let mut reply = names();
    reply.unavailable[1] = true;
    let result = store.finish_pairing_profile_names(b, reply).unwrap();
    assert_eq!(result.display_name, "Local (3)");
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
/// Several Profiles are made under one confirmation: what its own creations
/// made does not end the lease for the next one. Another change does, and
/// neither a name nor the completion is taken from a confirmation that does
/// not show the Profiles.
#[test]
fn creations_of_one_confirmation_follow_each_other_and_no_other_change_passes() {
    for change in ["none", "another creation", "local"] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (a, context) = ready_with_count(&mut store, 3);
        let first = store.finish_pairing_profile_names(a, names()).unwrap();
        let b = store
            .issue_pairing_profile_names(store.token(), parent(), 2, "Profile")
            .unwrap();
        let mut reply = names();
        reply.unavailable[1] = true;
        let second = store.finish_pairing_profile_names(b, reply).unwrap();
        let create = store
            .issue_pairing_profile_create(store.token(), first.effect)
            .unwrap();
        store
            .finish_pairing_profile_effect(
                create,
                Outcome::Created(LocalProfileId::new("made-1".into()).unwrap()),
            )
            .unwrap();
        match change {
            // A creation that this lease did not dispatch.
            "another creation" => {
                store.pairing_session.lease.as_mut().unwrap().made.clear();
            }
            "local" => {
                store
                    .db
                    .execute("UPDATE profiles SET guid='changed'", [])
                    .unwrap();
            }
            _ => {}
        }
        let before = f.scan();
        let create = store.issue_pairing_profile_create(store.token(), second.effect);
        if change != "none" {
            assert_eq!(
                create.unwrap_err(),
                Error::PairingReview(pairing_review::Refusal::Changed),
                "{change}"
            );
            assert_eq!(f.scan(), before);
            continue;
        }
        store
            .finish_pairing_profile_effect(
                create.unwrap(),
                Outcome::Created(LocalProfileId::new("made-2".into()).unwrap()),
            )
            .unwrap();
        // Every Profile is made and proven, and the confirmation is still
        // the one that does not show them.
        let before = f.scan();
        assert_eq!(
            store
                .complete_pairing(store.token(), parent(), &context.private)
                .unwrap_err(),
            Error::PairingReview(pairing_review::Refusal::Changed)
        );
        assert_eq!(f.scan(), before);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
fn prepared(store: &mut Store<'_, '_>) -> phi_core::ids::EffectId {
    let a = ready_names(store);
    let result = store.finish_pairing_profile_names(a, names()).unwrap();
    assert_eq!(result.display_name, "Local (2)");
    assert_eq!(result.stage, Stage::Prepared);
    result.effect
}

#[test]
fn native_names_dispatch_and_receipt_transactions_rollback_or_reopen_as_committed() {
    for step in ["names", "dispatch", "receipt"] {
        for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let names_attempt = ready_names(&mut store);
            let effect = store
                .inspect_pairing(store.token(), parent())
                .unwrap()
                .unwrap()
                .profile_step(1)
                .unwrap()
                .native_effect
                .unwrap();
            let mut a = None;
            let mut n = Some(names_attempt);
            if step != "names" {
                store
                    .finish_pairing_profile_names(n.take().unwrap(), names())
                    .unwrap();
                if step == "receipt" {
                    a = Some(
                        store
                            .issue_pairing_profile_create(store.token(), effect)
                            .unwrap(),
                    );
                }
            }
            let before = f.scan();
            store.failure = Some(failure);
            let failed = match step {
                "names" => store
                    .finish_pairing_profile_names(n.take().unwrap(), names())
                    .is_err(),
                "dispatch" => store
                    .issue_pairing_profile_create(store.token(), effect)
                    .is_err(),
                _ => store
                    .finish_pairing_profile_effect(
                        a.take().unwrap(),
                        Outcome::Created(LocalProfileId::new("new".into()).unwrap()),
                    )
                    .is_err(),
            };
            assert!(failed, "{step} {failure:?}");
            store.failure = None;
            if failure != Failure::Commit {
                assert_eq!(f.scan(), before);
            }
            drop(store);
            let store = Store::open(&mut control, &f.path).unwrap();
            let stage = store
                .inspect_pairing_profile(store.token(), effect)
                .unwrap()
                .map(|r| r.stage);
            let committed = failure == Failure::Commit;
            assert_eq!(
                stage,
                match step {
                    "names" => committed.then_some(Stage::Prepared),
                    "dispatch" => Some(if committed {
                        Stage::Pending
                    } else {
                        Stage::Prepared
                    }),
                    _ => Some(if committed {
                        Stage::Created
                    } else {
                        Stage::Pending
                    }),
                }
            );
        }
    }
}

#[test]
fn cancellation_refresh_and_failed_authorization_retire_native_creation_callbacks() {
    for action in [
        "cancel",
        "cancel-read-error",
        "refresh-read-error",
        "authorization",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let effect = prepared(&mut store);
        let a = store
            .issue_pairing_profile_create(store.token(), effect)
            .unwrap();
        if action == "authorization" {
            let registration = store
                .inspect_pairing(store.token(), parent())
                .unwrap()
                .unwrap()
                .registration;
            store.failure = Some(Failure::Row);
            assert!(
                store
                    .issue_device_status(store.token(), registration)
                    .is_err()
            );
            store.failure = None;
        } else if action.ends_with("read-error") {
            let db = Connection::open(f.dir.join("control.sqlite")).unwrap();
            db.execute_batch("ALTER TABLE control_meta RENAME TO unavailable_control")
                .unwrap();
            if action == "cancel-read-error" {
                assert!(store.cancel_pairing(store.token(), parent()).is_err());
            } else {
                store.retire_pairing_confirmation(store.token()).unwrap();
                assert!(store.ready(store.token()).is_err());
            }
            db.execute_batch("ALTER TABLE unavailable_control RENAME TO control_meta")
                .unwrap();
        } else {
            store.cancel_pairing(store.token(), parent()).unwrap();
        }
        let before = f.scan();
        assert!(
            store
                .finish_pairing_profile_effect(
                    a,
                    Outcome::Created(LocalProfileId::new("new".into()).unwrap())
                )
                .is_err(),
            "{action}"
        );
        assert_eq!(f.scan(), before);
        assert!(
            store
                .issue_pairing_profile_create(store.token(), effect)
                .is_err()
        );
        let a = store
            .issue_pairing_profile_lookup(store.token(), effect)
            .unwrap();
        assert!(a.is_lookup());
        store
            .finish_pairing_profile_effect(
                a,
                Outcome::Created(LocalProfileId::new("new".into()).unwrap()),
            )
            .unwrap();
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn unresolved_and_terminal_receipts_do_not_guess_or_replace_identity() {
    for terminal in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let effect = prepared(&mut store);
        let a = store
            .issue_pairing_profile_create(store.token(), effect)
            .unwrap();
        let before = f.scan();
        store
            .finish_pairing_profile_effect(a, Outcome::Unresolved)
            .unwrap();
        assert_eq!(f.scan(), before);
        for id in ["Default", "already-local"] {
            if id == "already-local" {
                store
                    .db
                    .execute(
                        "INSERT INTO profiles VALUES('already-local','g','Local',NULL,NULL,0,0,0)",
                        [],
                    )
                    .unwrap();
            }
            let a = store
                .issue_pairing_profile_lookup(store.token(), effect)
                .unwrap();
            assert!(
                store
                    .finish_pairing_profile_effect(
                        a,
                        Outcome::Created(LocalProfileId::new(id.into()).unwrap())
                    )
                    .is_err()
            );
        }
        let a = store
            .issue_pairing_profile_lookup(store.token(), effect)
            .unwrap();
        let b = store
            .issue_pairing_profile_lookup(store.token(), effect)
            .unwrap();
        assert!(
            store
                .finish_pairing_profile_effect(a, Outcome::NotCreated)
                .is_err()
        );
        let expected = if terminal {
            Outcome::NotCreated
        } else {
            Outcome::Created(LocalProfileId::new("new".into()).unwrap())
        };
        let final_state = store.finish_pairing_profile_effect(b, expected).unwrap();
        let before = f.scan();
        let a = store
            .issue_pairing_profile_lookup(store.token(), effect)
            .unwrap();
        let conflicting = if terminal {
            Outcome::Created(LocalProfileId::new("new".into()).unwrap())
        } else {
            Outcome::NotCreated
        };
        assert!(store.finish_pairing_profile_effect(a, conflicting).is_err());
        assert_eq!(f.scan(), before);
        let a = store
            .issue_pairing_profile_lookup(store.token(), effect)
            .unwrap();
        let same = if terminal {
            Outcome::NotCreated
        } else {
            Outcome::Created(LocalProfileId::new("new".into()).unwrap())
        };
        assert_eq!(
            store.finish_pairing_profile_effect(a, same).unwrap(),
            final_state
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn native_inventory_and_local_changes_refuse_preparation_or_dispatch() {
    for change in ["native", "incomplete", "all_occupied", "stale", "local"] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let a = ready_names(&mut store);
        let mut inventory = names();
        match change {
            "native" => inventory.native.clear(),
            "incomplete" => inventory.unavailable.clear(),
            "all_occupied" => inventory.unavailable.fill(true),
            "stale" => {
                store.retire_pairing_confirmation(store.token()).unwrap();
            }
            _ => {}
        }
        let before = f.scan();
        if change == "local" {
            let effect = store
                .finish_pairing_profile_names(a, inventory)
                .unwrap()
                .effect;
            store
                .db
                .execute("UPDATE profiles SET guid='changed'", [])
                .unwrap();
            let before = f.scan();
            assert!(
                store
                    .issue_pairing_profile_create(store.token(), effect)
                    .is_err()
            );
            assert_eq!(f.scan(), before);
        } else {
            assert!(
                store.finish_pairing_profile_names(a, inventory).is_err(),
                "{change}"
            );
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn corrupt_or_future_native_effect_rows_refuse_mount_without_mutating_evidence() {
    for sql in [
        "UPDATE host_effects SET kind=99",
        "UPDATE host_effects SET format_version=2",
        "UPDATE host_effects SET target_identity=x'01'",
        "UPDATE host_effects SET operation_uuid=zeroblob(16)",
        "UPDATE host_effects SET reconciliation_policy=2",
        "UPDATE host_effects SET mapping_revision=0",
        "UPDATE host_effects SET stage=99",
        "UPDATE host_effects SET request=zeroblob(33)",
        "UPDATE host_effects SET attempt_count=9",
        "UPDATE host_effects SET response=x'00'",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        prepared(&mut store);
        drop(store);
        let db = f.connection();
        db.execute(sql, []).unwrap();
        drop(db);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(f.scan(), before);
    }
}
#[test]
fn native_creation_is_durable_before_dispatch_and_reconciles_without_retry_after_restart() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let effect = prepared(&mut store);
    let mut host = FakeHost::open(&f);
    let a = store
        .issue_pairing_profile_create(store.token(), effect)
        .unwrap();
    assert_eq!(a.request().stage, Stage::Pending);
    assert!(matches!(
        host.perform(a.request(), true),
        Outcome::Created(_)
    ));
    assert!(
        store
            .issue_pairing_profile_create(store.token(), effect)
            .is_err()
    );
    let old_token = store.token();
    drop(store);
    drop(host);
    let mut host = FakeHost::open(&f);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .finish_pairing_profile_effect(
                a,
                Outcome::Created(LocalProfileId::new("created".into()).unwrap())
            )
            .is_err()
    );
    assert!(
        store
            .issue_pairing_profile_create(store.token(), effect)
            .is_err()
    );
    assert!(
        store
            .issue_pairing_profile_lookup(old_token, effect)
            .is_err()
    );
    let a = store
        .issue_pairing_profile_lookup(store.token(), effect)
        .unwrap();
    let outcome = host.perform(a.request(), false);
    let result = store.finish_pairing_profile_effect(a, outcome).unwrap();
    assert_eq!(result.stage, Stage::Created);
    assert_eq!(result.local.as_ref().unwrap().as_str(), "host-1");
    assert_eq!(host.count(), 1);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM profile_mappings", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .inspect_pairing_profile(store.token(), effect)
            .unwrap(),
        Some(result)
    );
}

/// Synthetic native port: its independent persistent ledger models the required
/// M5 contract, not Chromium's current API. Native creation and its provenance
/// are atomic here; actual hosts must establish an equivalent recovery boundary.
struct FakeHost {
    db: Connection,
}
impl FakeHost {
    fn open(f: &Fixture) -> Self {
        let db = Connection::open(f.dir.join("fake-native.sqlite")).unwrap();
        db.execute_batch("CREATE TABLE IF NOT EXISTS receipts(store BLOB,effect BLOB,local TEXT,PRIMARY KEY(store,effect)); CREATE TABLE IF NOT EXISTS native_profiles(local TEXT PRIMARY KEY,name TEXT,store BLOB,effect BLOB)").unwrap();
        Self { db }
    }
    fn count(&self) -> i64 {
        self.db
            .query_row("SELECT count(*) FROM native_profiles", [], |r| r.get(0))
            .unwrap()
    }
    fn perform(&mut self, effect: &Effect, create: bool) -> Outcome {
        use rusqlite::OptionalExtension;
        let tx = self.db.transaction().unwrap();
        let old: Option<Option<String>> = tx
            .query_row(
                "SELECT local FROM receipts WHERE store=? AND effect=?",
                params![
                    effect.store.as_bytes().as_slice(),
                    effect.effect.as_bytes().as_slice()
                ],
                |r| r.get(0),
            )
            .optional()
            .unwrap();
        let local = match old {
            Some(Some(local)) => {
                let same:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM native_profiles WHERE local=? AND store=? AND effect=?)",params![local,effect.store.as_bytes().as_slice(),effect.effect.as_bytes().as_slice()],|r|r.get(0)).unwrap();
                if !same {
                    return Outcome::Unresolved;
                }
                Some(local)
            }
            Some(None) => None,
            None => {
                let local = if create {
                    let count: i64 = tx
                        .query_row("SELECT count(*) FROM receipts", [], |r| r.get(0))
                        .unwrap();
                    let local = format!("host-{}", count + 1);
                    tx.execute(
                        "INSERT INTO native_profiles VALUES(?,?,?,?)",
                        params![
                            local,
                            effect.display_name,
                            effect.store.as_bytes().as_slice(),
                            effect.effect.as_bytes().as_slice()
                        ],
                    )
                    .unwrap();
                    Some(local)
                } else {
                    None
                };
                // A negative lookup seals this operation against delayed create.
                tx.execute(
                    "INSERT INTO receipts VALUES(?,?,?)",
                    params![
                        effect.store.as_bytes().as_slice(),
                        effect.effect.as_bytes().as_slice(),
                        local
                    ],
                )
                .unwrap();
                local
            }
        };
        tx.commit().unwrap();
        local.map_or(Outcome::NotCreated, |id| {
            Outcome::Created(LocalProfileId::new(id).unwrap())
        })
    }
}

#[test]
fn historic_native_receipt_does_not_prove_a_missing_or_replaced_native_object() {
    for replacement in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let effect = prepared(&mut store);
        let a = store
            .issue_pairing_profile_create(store.token(), effect)
            .unwrap();
        let mut host = FakeHost::open(&f);
        let outcome = host.perform(a.request(), true);
        let record = store.finish_pairing_profile_effect(a, outcome).unwrap();
        assert!(store.pairing_session.native_receipts.contains(&effect));
        if replacement {
            host.db
                .execute("UPDATE native_profiles SET effect=zeroblob(16)", [])
                .unwrap();
        } else {
            host.db.execute("DELETE FROM native_profiles", []).unwrap();
        }
        let a = store
            .issue_pairing_profile_lookup(store.token(), effect)
            .unwrap();
        let outcome = host.perform(a.request(), false);
        assert!(matches!(outcome, Outcome::Unresolved));
        let before = f.scan();
        assert_eq!(
            store.finish_pairing_profile_effect(a, outcome).unwrap(),
            record
        );
        assert!(!store.pairing_session.native_receipts.contains(&effect));
        assert!(matches!(host.perform(&record, true), Outcome::Unresolved));
        assert_eq!(f.scan(), before);
        assert_eq!(host.count(), i64::from(replacement));
    }
}

#[test]
fn unresolved_cancelled_create_blocks_replacement_until_host_seals_late_work() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (a, context) = ready_with_context(&mut store);
    let effect = store
        .finish_pairing_profile_names(a, names())
        .unwrap()
        .effect;
    let delayed = store
        .issue_pairing_profile_create(store.token(), effect)
        .unwrap();
    store.cancel_pairing(store.token(), parent()).unwrap();
    let c = context.confirm(&mut store, 3);
    let next = OperationId::from_bytes([222; 16]);
    let before = f.scan();
    assert!(matches!(
        store.begin_pairing_keys(store.token(), next, &c, &context.private, 5),
        Err(Error::Busy)
    ));
    assert_eq!(f.scan(), before);
    let a = store
        .issue_pairing_profile_lookup(store.token(), effect)
        .unwrap();
    store
        .finish_pairing_profile_effect(a, Outcome::Unresolved)
        .unwrap();
    let c = context.confirm(&mut store, 6);
    assert!(matches!(
        store.begin_pairing_keys(store.token(), next, &c, &context.private, 8),
        Err(Error::Busy)
    ));
    let mut host = FakeHost::open(&f);
    let a = store
        .issue_pairing_profile_lookup(store.token(), effect)
        .unwrap();
    let outcome = host.perform(a.request(), false);
    store.finish_pairing_profile_effect(a, outcome).unwrap();
    assert!(matches!(
        host.perform(delayed.request(), true),
        Outcome::NotCreated
    ));
    assert_eq!(host.count(), 0);
    assert!(
        store
            .finish_pairing_profile_effect(delayed, Outcome::NotCreated)
            .is_err()
    );
    let c = context.confirm(&mut store, 9);
    store
        .begin_pairing_keys(store.token(), next, &c, &context.private, 11)
        .unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn late_name_inventory_never_prepares_a_native_effect() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let mut attempt = ready_names(&mut store);
    attempt.expire_for_test();
    let before = f.scan();
    assert!(matches!(
        store.finish_pairing_profile_names(attempt, names()),
        Err(Error::PairingReview(
            pairing_review::Refusal::FreshPreviewRequired
        ))
    ));
    assert_eq!(f.scan(), before);
}
