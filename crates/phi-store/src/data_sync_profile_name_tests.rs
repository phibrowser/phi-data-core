use super::*;
use crate::data::sync::metadata::names::{self, Stage};
use phi_core::ids::ProfileUuid;
fn operation(n: u8) -> OperationId {
    OperationId::from_bytes([n; 16])
}
fn stage(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    name: &str,
    version: u64,
) -> sync::Handle {
    let id = mapped(store).0;
    let h = begin(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(
            b"profile-name",
            false,
            &[arrival(version, &profile(&id, name, version as i64 * 10))],
        ),
    )
    .unwrap();
    h
}
fn prepare(store: &mut Store<'_, '_>, h: &sync::Handle, op: u8) {
    let id = ProfileUuid::new(mapped(store).0).unwrap();
    let effect = store
        .prepare_sync_profile_name(store.token(), h, operation(op), id)
        .unwrap();
    assert_eq!(effect.stage, Stage::Prepared);
}
fn applied(store: &mut Store<'_, '_>, attempt: names::Attempt, name: &str) -> names::Effect {
    let local = attempt.request().local.clone();
    store
        .finish_sync_profile_name(
            attempt,
            names::Outcome::Applied {
                local,
                name: name.into(),
            },
        )
        .unwrap()
}

#[test]
fn native_name_receipt_preserves_the_wire_name_and_native_suffix_without_renaming_forever() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let before = mapped(&store).1;
    let h = stage(&mut store, &private, &proof, "Remote", 1);
    prepare(&mut store, &h, 171);
    assert_eq!(mapped(&store).1, before);
    let attempt = store
        .issue_sync_profile_name(store.token(), &h, operation(171))
        .unwrap();
    assert!(!attempt.is_lookup());
    assert_eq!(attempt.mount_token(), store.token());
    assert_eq!(attempt.request().name, "Remote");
    assert_eq!(
        store
            .sync_profile_name_effect(store.token(), operation(171))
            .unwrap()
            .unwrap()
            .stage,
        Stage::Unknown
    );
    assert_eq!(
        applied(&mut store, attempt, "Remote (2)").stage,
        Stage::Applied
    );
    assert_eq!(mapped(&store).1, "Remote (2)");
    assert!(
        store
            .pending_sync_metadata(store.token(), None)
            .unwrap()
            .is_empty()
    );
    stage(&mut store, &private, &proof, "Remote", 2);
    assert_eq!(mapped(&store).1, "Remote (2)");
    assert!(
        store
            .pending_sync_metadata(store.token(), None)
            .unwrap()
            .is_empty()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pending_names_list_the_profiles_that_a_pull_left_and_the_renames_without_an_answer() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = ProfileUuid::new(mapped(&store).0).unwrap();
    let h = stage(&mut store, &private, &proof, "Remote", 1);
    // The pull left the account's name for the host. Reading that writes
    // nothing.
    let before = f.scan();
    let pending = store.pending_sync_profile_names(store.token()).unwrap();
    assert_eq!(f.scan(), before);
    assert!(pending.unanswered.is_empty());
    assert_eq!(pending.profiles, [id]);
    // A rename that was dispatched and has no answer is listed by its
    // operation, also after a restart, and its Profile is not listed again.
    prepare(&mut store, &h, 171);
    let attempt = store
        .issue_sync_profile_name(store.token(), &h, operation(171))
        .unwrap();
    drop(attempt);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let pending = store.pending_sync_profile_names(store.token()).unwrap();
    assert_eq!(pending.unanswered, [operation(171)]);
    assert!(pending.profiles.is_empty());
    // The answer of a lookup settles it, and nothing waits any more.
    let lookup = store
        .lookup_sync_profile_name(store.token(), operation(171))
        .unwrap();
    applied(&mut store, lookup, "Remote");
    assert_eq!(
        store.pending_sync_profile_names(store.token()).unwrap(),
        names::PendingNames::default()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn unknown_native_rename_survives_restart_and_only_an_exact_lookup_receipt_can_resolve_it() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = stage(&mut store, &private, &proof, "Remote", 1);
    prepare(&mut store, &h, 171);
    let attempt = store
        .issue_sync_profile_name(store.token(), &h, operation(171))
        .unwrap();
    let request = attempt.request().clone();
    drop(attempt);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"drained", false, &[])).unwrap();
    assert!(
        store
            .issue_sync_profile_name(store.token(), &h, operation(171))
            .is_err()
    );
    let lookup = store
        .lookup_sync_profile_name(store.token(), operation(171))
        .unwrap();
    assert!(lookup.is_lookup());
    assert_eq!(lookup.request(), &request);
    let effect = store
        .finish_sync_profile_name(lookup, names::Outcome::Unresolved)
        .unwrap();
    assert_eq!(effect.stage, Stage::Unknown);
    let lookup = store
        .lookup_sync_profile_name(store.token(), operation(171))
        .unwrap();
    applied(&mut store, lookup, "Remote");
    assert!(
        store
            .lookup_sync_profile_name(store.token(), operation(171))
            .is_err()
    );
    assert_eq!(mapped(&store).1, "Remote");
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn a_late_rename_receipt_cannot_complete_a_newer_pending_remote_name() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = stage(&mut store, &private, &proof, "First", 1);
    prepare(&mut store, &h, 171);
    let attempt = store
        .issue_sync_profile_name(store.token(), &h, operation(171))
        .unwrap();
    let h = stage(&mut store, &private, &proof, "Second", 2);
    assert!(
        store
            .finish_sync_profile_name(
                attempt,
                names::Outcome::Applied {
                    local: LocalProfileId::new("Default".into()).unwrap(),
                    name: "First".into()
                }
            )
            .is_err()
    );
    let lookup = store
        .lookup_sync_profile_name(store.token(), operation(171))
        .unwrap();
    applied(&mut store, lookup, "First");
    assert_eq!(mapped(&store).1, "First");
    let pending = store.pending_sync_metadata(store.token(), None).unwrap();
    let Some(EntityKind::Profile(p)) = PhiEntity::decode(&pending[0].projection).unwrap().kind
    else {
        panic!()
    };
    assert_eq!(wire::value(&p.name).str(), "Second");
    prepare(&mut store, &h, 172);
    let a = store
        .issue_sync_profile_name(store.token(), &h, operation(172))
        .unwrap();
    applied(&mut store, a, "Second");
    assert!(
        store
            .pending_sync_metadata(store.token(), None)
            .unwrap()
            .is_empty()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn native_effect_dispatch_and_receipt_transactions_survive_faults_without_double_execution() {
    for (dispatch, failure) in [
        (true, Failure::SyncNative(0)),
        (true, Failure::Commit),
        (false, Failure::SyncNative(1)),
        (false, Failure::SyncNative(2)),
        (false, Failure::SyncNative(3)),
        (false, Failure::Row),
        (false, Failure::Sequence),
        (false, Failure::Commit),
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = stage(&mut store, &private, &proof, "Remote", 1);
        prepare(&mut store, &h, 171);
        let before = if dispatch {
            let before = f.scan();
            store.failure = Some(failure);
            assert!(
                store
                    .issue_sync_profile_name(store.token(), &h, operation(171))
                    .is_err()
            );
            before
        } else {
            let a = store
                .issue_sync_profile_name(store.token(), &h, operation(171))
                .unwrap();
            let before = f.scan();
            store.failure = Some(failure);
            assert!(
                store
                    .finish_sync_profile_name(
                        a,
                        names::Outcome::Applied {
                            local: LocalProfileId::new("Default".into()).unwrap(),
                            name: "Remote".into()
                        }
                    )
                    .is_err()
            );
            before
        };
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let stage = store
            .sync_profile_name_effect(store.token(), operation(171))
            .unwrap()
            .unwrap()
            .stage;
        assert_eq!(
            stage,
            match (dispatch, failure == Failure::Commit) {
                (true, false) => Stage::Prepared,
                (false, true) => Stage::Applied,
                _ => Stage::Unknown,
            }
        );
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn stale_preparations_security_retirement_and_wrong_native_identity_cannot_apply_names() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = stage(&mut store, &private, &proof, "First", 1);
    prepare(&mut store, &h, 171);
    let h = stage(&mut store, &private, &proof, "Second", 2);
    assert!(
        store
            .issue_sync_profile_name(store.token(), &h, operation(171))
            .is_err()
    );
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"drained", false, &[])).unwrap();
    prepare(&mut store, &h, 172);
    let a = store
        .issue_sync_profile_name(store.token(), &h, operation(172))
        .unwrap();
    let _proof = fresh(&mut store, &private);
    assert!(
        store
            .finish_sync_profile_name(a, names::Outcome::Refused)
            .is_err()
    );
    let a = store
        .lookup_sync_profile_name(store.token(), operation(172))
        .unwrap();
    assert!(
        store
            .finish_sync_profile_name(
                a,
                names::Outcome::Applied {
                    local: LocalProfileId::new("other".into()).unwrap(),
                    name: "Second".into()
                }
            )
            .is_err()
    );
    assert_eq!(
        store
            .sync_profile_name_effect(store.token(), operation(172))
            .unwrap()
            .unwrap()
            .stage,
        Stage::Unknown
    );
    let a = store
        .lookup_sync_profile_name(store.token(), operation(172))
        .unwrap();
    assert_eq!(
        store
            .finish_sync_profile_name(a, names::Outcome::Refused)
            .unwrap()
            .stage,
        Stage::Refused
    );
    assert_eq!(
        store
            .pending_sync_metadata(store.token(), None)
            .unwrap()
            .len(),
        1
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn native_preparation_failures_and_later_unreadable_payloads_never_authorize_an_effect() {
    for failure in [
        Failure::SyncNative(0),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = stage(&mut store, &private, &proof, "Remote", 1);
        let id = ProfileUuid::new(mapped(&store).0).unwrap();
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store
                .prepare_sync_profile_name(store.token(), &h, operation(171), id.clone())
                .is_err()
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .sync_profile_name_effect(store.token(), operation(171))
                .unwrap()
                .is_some(),
            failure == Failure::Commit
        );
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before);
        }
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        finish(&mut store, &h, &private, &page(b"drained", false, &[])).unwrap();
        store
            .prepare_sync_profile_name(store.token(), &h, operation(171), id.clone())
            .unwrap();
        let h = begin(&mut store, &private, &proof);
        let tag = EntityKey {
            kind: phi_core::projection::Kind::Profile,
            identity: id.as_bytes().to_vec(),
        }
        .tag()
        .unwrap();
        finish(
            &mut store,
            &h,
            &private,
            &page(b"unreadable", false, &[entity(&tag, 2, false, b"bad")]),
        )
        .unwrap();
        assert!(
            store
                .issue_sync_profile_name(store.token(), &h, operation(171))
                .is_err()
        );
        assert_eq!(
            store
                .sync_profile_name_effect(store.token(), operation(171))
                .unwrap()
                .unwrap()
                .stage,
            Stage::Prepared
        );
    }
}

#[test]
fn cleanup_requires_native_reconciliation_and_retires_settled_effects_with_cursors() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = stage(&mut store, &private, &proof, "Remote", 1);
    prepare(&mut store, &h, 171);
    let late = store
        .issue_sync_profile_name(store.token(), &h, operation(171))
        .unwrap();
    let cleanup = operation(233);
    store
        .stage_sync_cleanup(
            store.token(),
            cleanup,
            operation(191),
            cleanup::Mode::Reconfigure,
        )
        .unwrap();
    cleanup_tests::quiesce(&mut store, cleanup);
    assert!(matches!(
        store.retire_local_sync_metadata(store.token(), cleanup),
        Err(Error::CleanupPendingNativeEffects)
    ));
    assert!(
        store
            .finish_sync_profile_name(late, names::Outcome::Refused)
            .is_err()
    );
    let lookup = store
        .lookup_sync_profile_name(store.token(), operation(171))
        .unwrap();
    applied(&mut store, lookup, "Remote");
    cleanup_tests::quiesce(&mut store, cleanup);
    let before = f.scan();
    store.failure = Some(Failure::CleanupStage(1));
    assert!(
        store
            .retire_local_sync_metadata(store.token(), cleanup)
            .is_err()
    );
    assert_eq!(f.scan(), before);
    store.failure = None;
    cleanup_tests::quiesce(&mut store, cleanup);
    store
        .retire_local_sync_metadata(store.token(), cleanup)
        .unwrap();
    assert!(
        store
            .sync_profile_name_effect(store.token(), operation(171))
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .pending_sync_metadata(store.token(), None)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT display_name FROM profiles WHERE local_id='Default'",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "Remote"
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn corrupted_native_effect_binding_or_receipt_refuses_mount_without_repair() {
    for sql in [
        "UPDATE host_effects SET target_identity=CAST('other' AS BLOB) WHERE kind=2",
        "UPDATE host_effects SET stage=3 WHERE kind=2",
        "UPDATE host_effects SET mapping_revision=mapping_revision+1 WHERE kind=2",
        "UPDATE host_effects SET request=substr(request,1,length(request)-1) WHERE kind=2",
        "UPDATE host_effects SET operation_uuid=zeroblob(16) WHERE kind=2",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = stage(&mut store, &private, &proof, "Remote", 1);
        prepare(&mut store, &h, 171);
        store
            .issue_sync_profile_name(store.token(), &h, operation(171))
            .unwrap();
        store.db.execute(sql, []).unwrap();
        drop(store);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn a_terminal_native_refusal_waits_for_a_new_drained_round_before_another_attempt() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = stage(&mut store, &private, &proof, "Remote", 1);
    prepare(&mut store, &h, 171);
    let a = store
        .issue_sync_profile_name(store.token(), &h, operation(171))
        .unwrap();
    store
        .finish_sync_profile_name(a, names::Outcome::Refused)
        .unwrap();
    prepare(&mut store, &h, 172);
    assert!(matches!(
        store.issue_sync_profile_name(store.token(), &h, operation(172)),
        Err(Error::Busy)
    ));
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"drained", false, &[])).unwrap();
    let a = store
        .issue_sync_profile_name(store.token(), &h, operation(172))
        .unwrap();
    applied(&mut store, a, "Remote");
    assert!(
        store
            .pending_sync_metadata(store.token(), None)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_late_native_rename_reopens_correction_when_a_newer_page_had_appeared_already_satisfied() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = stage(&mut store, &private, &proof, "Original", 1);
    prepare(&mut store, &h, 170);
    let a = store
        .issue_sync_profile_name(store.token(), &h, operation(170))
        .unwrap();
    applied(&mut store, a, "Original");
    let original = mapped(&store).1;
    let h = stage(&mut store, &private, &proof, "First", 2);
    prepare(&mut store, &h, 171);
    let a = store
        .issue_sync_profile_name(store.token(), &h, operation(171))
        .unwrap();
    drop(a);
    stage(&mut store, &private, &proof, &original, 3);
    assert!(
        store
            .pending_sync_metadata(store.token(), None)
            .unwrap()
            .is_empty()
    );
    let lookup = store
        .lookup_sync_profile_name(store.token(), operation(171))
        .unwrap();
    applied(&mut store, lookup, "First");
    assert_eq!(mapped(&store).1, "First");
    assert_eq!(
        store
            .pending_sync_metadata(store.token(), None)
            .unwrap()
            .len(),
        1
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"drained", false, &[])).unwrap();
    prepare(&mut store, &h, 172);
    let a = store
        .issue_sync_profile_name(store.token(), &h, operation(172))
        .unwrap();
    assert_eq!(a.request().name, original);
    applied(&mut store, a, &original);
    assert!(
        store
            .pending_sync_metadata(store.token(), None)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn two_prepared_native_names_cannot_dispatch_on_the_same_local_across_rounds() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = stage(&mut store, &private, &proof, "Remote", 1);
    prepare(&mut store, &h, 171);
    prepare(&mut store, &h, 172);
    let a = store
        .issue_sync_profile_name(store.token(), &h, operation(171))
        .unwrap();
    drop(a);
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"drained", false, &[])).unwrap();
    assert!(matches!(
        store.issue_sync_profile_name(store.token(), &h, operation(172)),
        Err(Error::Busy)
    ));
    assert_eq!(
        store
            .sync_profile_name_effect(store.token(), operation(171))
            .unwrap()
            .unwrap()
            .stage,
        Stage::Unknown
    );
    assert_eq!(
        store
            .sync_profile_name_effect(store.token(), operation(172))
            .unwrap()
            .unwrap()
            .stage,
        Stage::Prepared
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
