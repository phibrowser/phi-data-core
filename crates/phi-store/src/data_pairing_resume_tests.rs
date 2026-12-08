use super::{pairing_key_tests::confirm_registry, pairing_preview_tests::setup, *};
use pairing::native_profiles::{Names, Outcome};
use pairing_review::{Choices, NativeProfile};
use phi_core::{
    ids::{EffectId, ProfileUuid},
    keys::{DevicePrivateKey, SymmetricKey, bootstrap::Draft},
    pairing::profiles,
};
#[path = "data_pairing_materialization_tests.rs"]
pub(in crate::data::tests) mod materialization_tests;

fn parent() -> OperationId {
    OperationId::from_bytes([224; 16])
}
fn local(id: &str, name: &str) -> NativeProfile {
    NativeProfile {
        id: LocalProfileId::new(id.into()).unwrap(),
        name: name.into(),
        device_only: false,
    }
}
struct Context {
    operation: OperationId,
    private: DevicePrivateKey,
    draft: Draft,
    proof: registration::DeviceAuthorization,
    rows: Vec<(ProfileUuid, Vec<u8>)>,
}
impl Context {
    fn confirm(
        &self,
        store: &mut Store<'_, '_>,
        native: &[NativeProfile],
        now: u64,
    ) -> pairing_review::Confirmation {
        let mut choices = Choices::default();
        for (index, (remote, _)) in self.rows.iter().enumerate().skip(1) {
            let id = format!("created-{index}");
            choices.remotes.insert(
                remote.clone(),
                if native.iter().any(|p| p.id.as_str() == id) {
                    profiles::RemoteChoice::Adopt(LocalProfileId::new(id).unwrap())
                } else {
                    profiles::RemoteChoice::CreateLocal
                },
            );
        }
        confirm_registry(
            store,
            &self.proof,
            &self.private,
            &self.rows,
            now,
            native,
            choices,
        )
    }
    fn read_child(&self, store: &mut Store<'_, '_>, ordinal: usize) {
        let step = store
            .inspect_pairing(store.token(), self.operation)
            .unwrap()
            .unwrap()
            .profile_step(ordinal)
            .unwrap();
        let a = store
            .issue_key_read(store.token(), step.key_operation, &self.proof)
            .unwrap();
        store
            .finish_key_read(
                a,
                key_effects::ReadResult::Envelope(&self.rows[ordinal].1),
                &self.private,
            )
            .unwrap();
    }
    fn refresh(&mut self, store: &mut Store<'_, '_>) {
        let (proof, ark) = super::registration_tests::authorize(store, &self.draft, &self.private);
        let cipher = phi_core::keys::profiles::seal(
            &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
            "phi",
            None,
            &ark,
        )
        .unwrap();
        let a = store
            .issue_key_read(store.token(), OperationId::from_bytes([21; 16]), &proof)
            .unwrap();
        store
            .finish_key_read(a, key_effects::ReadResult::Envelope(&cipher), &self.private)
            .unwrap();
        self.proof = proof;
    }
}
fn started(store: &mut Store<'_, '_>) -> (Context, EffectId) {
    started_at(store, parent())
}
fn started_at(store: &mut Store<'_, '_>, operation: OperationId) -> (Context, EffectId) {
    started_with_identity(store, operation, None, 3)
}
fn started_with_identity(
    store: &mut Store<'_, '_>,
    operation: OperationId,
    identity: Option<u8>,
    count: usize,
) -> (Context, EffectId) {
    let (private, draft, proof, ark) = setup(store);
    let rows = (0..count)
        .map(|i| {
            (
                ProfileUuid::new(format!("remote-{i}")).unwrap(),
                phi_core::keys::profiles::seal(
                    &SymmetricKey::from_bytes(&[38; 32]).unwrap(),
                    &format!("Remote {i}"),
                    Some(i == 0),
                    &ark,
                )
                .unwrap(),
            )
        })
        .collect();
    let context = Context {
        operation,
        private,
        draft,
        proof,
        rows,
    };
    let c = context.confirm(store, &[local("Default", "Local")], 0);
    let plan = store
        .begin_pairing_keys(store.token(), operation, &c, &context.private, 2)
        .unwrap();
    context.read_child(store, 1);
    let a = store
        .issue_pairing_profile_names(store.token(), operation, 1, "Profile")
        .unwrap();
    let effect = store
        .finish_pairing_profile_names(
            a,
            Names {
                native: vec![local("Default", "Local")],
                unavailable: vec![false; 51],
            },
        )
        .unwrap();
    let a = store
        .issue_pairing_profile_create(store.token(), effect.effect)
        .unwrap();
    store
        .finish_pairing_profile_effect(
            a,
            if let Some(identity) = identity {
                Outcome::CreatedIncarnation {
                    local: LocalProfileId::new("created-1".into()).unwrap(),
                    incarnation: [identity; 32],
                }
            } else {
                Outcome::Created(LocalProfileId::new("created-1".into()).unwrap())
            },
        )
        .unwrap();
    assert_eq!(
        effect.effect,
        plan.profile_step(1).unwrap().native_effect.unwrap()
    );
    (context, effect.effect)
}
fn prove(store: &mut Store<'_, '_>, effect: EffectId) {
    let a = store
        .issue_pairing_profile_lookup(store.token(), effect)
        .unwrap();
    store
        .finish_pairing_profile_effect(
            a,
            Outcome::Created(LocalProfileId::new("created-1".into()).unwrap()),
        )
        .unwrap();
}

#[test]
fn native_metadata_and_pairing_completion_commit_together_or_reopen_without_partial_rows() {
    for failure in [
        None,
        Some(Failure::PairingMetadata(1)),
        Some(Failure::PairingMetadata(2)),
        Some(Failure::PairingMapping(0)),
        Some(Failure::PairingMapping(2)),
        Some(Failure::PairingEnrollment),
        Some(Failure::Receipt),
        Some(Failure::Row),
        Some(Failure::Sequence),
        Some(Failure::Commit),
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (context, effect) = started(&mut store);
        let mut native = vec![local("Default", "Local"), local("created-1", "Remote 1")];
        let c = context.confirm(&mut store, &native, 3);
        prove(&mut store, effect);
        store
            .begin_pairing_keys(store.token(), parent(), &c, &context.private, 5)
            .unwrap();
        context.read_child(&mut store, 2);
        let a = store
            .issue_pairing_profile_names(store.token(), parent(), 2, "Profile")
            .unwrap();
        let second = store
            .finish_pairing_profile_names(
                a,
                Names {
                    native: native.clone(),
                    unavailable: vec![false; 51],
                },
            )
            .unwrap();
        let a = store
            .issue_pairing_profile_create(store.token(), second.effect)
            .unwrap();
        store
            .finish_pairing_profile_effect(
                a,
                Outcome::Created(LocalProfileId::new("created-2".into()).unwrap()),
            )
            .unwrap();
        native.push(local("created-2", "Remote 2"));
        let c = context.confirm(&mut store, &native, 6);
        for e in [effect, second.effect] {
            let a = store
                .issue_pairing_profile_lookup(store.token(), e)
                .unwrap();
            let id = if e == effect {
                "created-1"
            } else {
                "created-2"
            };
            store
                .finish_pairing_profile_effect(
                    a,
                    Outcome::Created(LocalProfileId::new(id.into()).unwrap()),
                )
                .unwrap();
        }
        store
            .begin_pairing_keys(store.token(), parent(), &c, &context.private, 8)
            .unwrap();
        for ordinal in 0..3 {
            context.read_child(&mut store, ordinal);
        }
        for e in [effect, second.effect] {
            let a = store
                .issue_pairing_profile_lookup(store.token(), e)
                .unwrap();
            let id = if e == effect {
                "created-1"
            } else {
                "created-2"
            };
            store
                .finish_pairing_profile_effect(
                    a,
                    Outcome::Created(LocalProfileId::new(id.into()).unwrap()),
                )
                .unwrap();
        }
        let before = f.scan();
        let header = header(&store.db).unwrap();
        if failure.is_none() {
            // Exercise completion's provenance gate with actual created native
            // Profiles and an otherwise valid lease/key authorization.
            assert!(store.pairing_session.lease.is_some());
            let receipts = std::mem::take(&mut store.pairing_session.native_receipts);
            assert!(!receipts.is_empty());
            assert!(
                store
                    .complete_pairing(store.token(), parent(), &context.private)
                    .is_err()
            );
            assert_eq!(f.scan(), before);
            assert!(store.pairing_session.lease.is_some());
            store.pairing_session.native_receipts = receipts;
        }
        store.failure = failure;
        let result = store.complete_pairing(store.token(), parent(), &context.private);
        assert_eq!(result.is_ok(), failure.is_none(), "{failure:?}: {result:?}");
        if failure.is_some() && failure != Some(Failure::Commit) {
            assert_eq!(f.scan(), before, "{failure:?}");
            store.failure = None;
            assert!(
                store
                    .complete_pairing(store.token(), parent(), &context.private)
                    .is_err()
            );
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let committed = failure.is_none() || failure == Some(Failure::Commit);
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM profiles", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            if committed { 3 } else { 1 }
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM profile_mappings", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            if committed { 3 } else { 0 }
        );
        if committed {
            let result = store
                .complete_pairing(store.token(), parent(), &context.private)
                .unwrap();
            assert_eq!(
                result,
                super::Outcome::Changed(StoreRevision::new(header.0 + 1).unwrap())
            );
            for ordinal in [1, 2] {
                let (guid, name, date): (String, String, Vec<u8>) = store
                    .db
                    .query_row(
                        "SELECT guid,display_name,created_at FROM profiles WHERE local_id=?",
                        [format!("created-{ordinal}")],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .unwrap();
                assert_eq!(
                    guid,
                    phi_core::ids::generate_local_profile_guid(
                        store.token().store,
                        parent(),
                        ordinal
                    )
                );
                assert_eq!(name, format!("Remote {ordinal}"));
                LocalTimestamp::decode(&date).unwrap();
            }
        }
    }
}
#[test]
fn own_created_native_profile_survives_restart_and_resumes_remaining_effects() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (mut context, effect) = started(&mut store);
    let original = store
        .inspect_pairing(store.token(), parent())
        .unwrap()
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    context.refresh(&mut store);
    // Native order can place this operation's new Profile before old locals.
    // Removing only the proven creation must preserve the original old order.
    let native = vec![local("created-1", "Remote 1"), local("Default", "Local")];
    let c = context.confirm(&mut store, &native, 3);
    prove(&mut store, effect);
    let resumed = store
        .begin_pairing_keys(store.token(), parent(), &c, &context.private, 5)
        .unwrap();
    assert_eq!(resumed, original);
    assert!(
        store
            .issue_pairing_profile_create(store.token(), effect)
            .is_err()
    );
    context.read_child(&mut store, 2);
    let a = store
        .issue_pairing_profile_names(store.token(), parent(), 2, "Profile")
        .unwrap();
    let next = store
        .finish_pairing_profile_names(
            a,
            Names {
                native,
                unavailable: vec![false; 51],
            },
        )
        .unwrap();
    let a = store
        .issue_pairing_profile_create(store.token(), next.effect)
        .unwrap();
    store
        .finish_pairing_profile_effect(
            a,
            Outcome::Created(LocalProfileId::new("created-2".into()).unwrap()),
        )
        .unwrap();
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM host_effects WHERE stage=3", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM profiles", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM profile_mappings", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn native_creation_requires_a_fresh_successful_provenance_check_after_confirmation() {
    for case in [
        "missing",
        "before_review",
        "unresolved",
        "failed_read",
        "superseded",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (context, effect) = started(&mut store);
        let native = vec![local("Default", "Local"), local("created-1", "Remote 1")];
        if case == "before_review" {
            prove(&mut store, effect);
        }
        let c = context.confirm(&mut store, &native, 3);
        if !matches!(case, "missing" | "before_review") {
            prove(&mut store, effect);
        }
        if case == "unresolved" {
            let a = store
                .issue_pairing_profile_lookup(store.token(), effect)
                .unwrap();
            store
                .finish_pairing_profile_effect(a, Outcome::Unresolved)
                .unwrap();
        } else if case == "failed_read" {
            let db = Connection::open(f.dir.join("control.sqlite")).unwrap();
            db.execute_batch("ALTER TABLE control_meta RENAME TO unavailable_control")
                .unwrap();
            assert!(
                store
                    .issue_pairing_profile_lookup(store.token(), effect)
                    .is_err()
            );
            db.execute_batch("ALTER TABLE unavailable_control RENAME TO control_meta")
                .unwrap();
        } else if case == "superseded" {
            let a = store
                .issue_pairing_profile_lookup(store.token(), effect)
                .unwrap();
            let b = store
                .issue_pairing_profile_lookup(store.token(), effect)
                .unwrap();
            assert!(
                store
                    .finish_pairing_profile_effect(
                        a,
                        Outcome::Created(LocalProfileId::new("created-1".into()).unwrap())
                    )
                    .is_err()
            );
            store
                .finish_pairing_profile_effect(b, Outcome::Unresolved)
                .unwrap();
        }
        let before = f.scan();
        assert!(
            store
                .begin_pairing_keys(store.token(), parent(), &c, &context.private, 5)
                .is_err(),
            "{case}"
        );
        assert_eq!(f.scan(), before);
        assert!(
            store
                .issue_pairing_profile_names(store.token(), parent(), 2, "Profile")
                .is_err()
        );
        // Failed admission consumes this confirmation. Fresh review and exact
        // proof recover the same parent; no operation or key is regenerated.
        let c = context.confirm(&mut store, &native, 6);
        prove(&mut store, effect);
        store
            .begin_pairing_keys(store.token(), parent(), &c, &context.private, 8)
            .unwrap();
    }
}

#[test]
fn retained_receipts_cannot_authorize_same_named_or_unavailable_native_identities() {
    use super::pairing_key_tests::preview_registry;
    for case in [
        "unknown",
        "same_name",
        "missing_default",
        "duplicate",
        "unavailable_stored",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (context, _) = started(&mut store);
        let mut native = vec![local("Default", "Local"), local("created-1", "Remote 1")];
        match case {
            "unknown" => native.push(local("unrelated", "Other")),
            "same_name" => native[1] = local("other-id", "Remote 1"),
            "missing_default" => {
                native.remove(0);
            }
            "duplicate" => native.push(native[1].clone()),
            "unavailable_stored" => {
                store.db.execute("INSERT INTO profiles VALUES('created-1','unavailable','Remote 1',NULL,NULL,1,0,0)",[]).unwrap();
            }
            _ => unreachable!(),
        }
        let h = preview_registry(
            &mut store,
            &context.proof,
            &context.private,
            &context.rows,
            3,
        );
        let a = store.issue_pairing_review(store.token(), &h, 3).unwrap();
        let before = f.scan();
        assert!(
            store
                .finish_pairing_review(a, pairing_review::InventoryResult::Observed(native), 3)
                .is_err(),
            "{case}"
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn own_creations_do_not_hide_changed_names_local_rows_or_redirected_choices() {
    for case in ["rename", "local_row", "redirect", "missing_created"] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (context, effect) = started(&mut store);
        let mut native = vec![local("Default", "Local"), local("created-1", "Remote 1")];
        if case == "rename" {
            native[1].name = "Changed".into();
        }
        if case == "local_row" {
            store
                .db
                .execute("UPDATE profiles SET guid='edited'", [])
                .unwrap();
        }
        if case == "missing_created" {
            native.pop();
        }
        let c = if case == "redirect" {
            let mut choices = Choices::default();
            choices.remotes.insert(
                context.rows[1].0.clone(),
                profiles::RemoteChoice::CreateLocal,
            );
            choices.remotes.insert(
                context.rows[2].0.clone(),
                profiles::RemoteChoice::Adopt(native[1].id.clone()),
            );
            confirm_registry(
                &mut store,
                &context.proof,
                &context.private,
                &context.rows,
                3,
                &native,
                choices,
            )
        } else {
            context.confirm(&mut store, &native, 3)
        };
        prove(&mut store, effect);
        let before = f.scan();
        assert!(
            store
                .begin_pairing_keys(store.token(), parent(), &c, &context.private, 5)
                .is_err(),
            "{case}"
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn cancellation_allows_explicit_new_review_to_reuse_a_created_profile_without_recreating_it() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (context, effect) = started(&mut store);
    store.cancel_pairing(store.token(), parent()).unwrap();
    // A local rename requires new consent, but must not strand the exact
    // receipt-created identity or force another native Profile to be created.
    let native = vec![local("created-1", "Renamed"), local("Default", "Local")];
    let c = context.confirm(&mut store, &native, 3);
    prove(&mut store, effect);
    let new_parent = OperationId::from_bytes([225; 16]);
    let op = store
        .begin_pairing_keys(store.token(), new_parent, &c, &context.private, 5)
        .unwrap();
    assert!(op.profiles.iter().any(|p|matches!(p,profiles::Decision::Adopt{local,remote} if local.as_str()=="created-1" && remote==&context.rows[1].0)));
    assert_eq!(
        op.profiles
            .iter()
            .filter(|p| matches!(p, profiles::Decision::CreateLocal { .. }))
            .count(),
        1
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM host_effects", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert!(
        store
            .issue_pairing_profile_create(store.token(), effect)
            .is_err()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn a_new_native_receipt_invalidates_inflight_reviews_and_existing_write_leases() {
    use super::pairing_key_tests::preview_registry;
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (context, effect) = started(&mut store);
    let native = vec![local("Default", "Local"), local("created-1", "Remote 1")];
    // The old lease is already stale even if a host has not delivered a list
    // notification yet: the core knows that one native creation landed.
    assert!(
        store
            .issue_pairing_profile_names(store.token(), parent(), 2, "Profile")
            .is_err()
    );
    let c = context.confirm(&mut store, &native, 3);
    prove(&mut store, effect);
    store
        .begin_pairing_keys(store.token(), parent(), &c, &context.private, 5)
        .unwrap();
    context.read_child(&mut store, 2);
    let a = store
        .issue_pairing_profile_names(store.token(), parent(), 2, "Profile")
        .unwrap();
    let next = store
        .finish_pairing_profile_names(
            a,
            Names {
                native: native.clone(),
                unavailable: vec![false; 51],
            },
        )
        .unwrap();
    let delayed = store
        .issue_pairing_profile_create(store.token(), next.effect)
        .unwrap();
    let h = preview_registry(
        &mut store,
        &context.proof,
        &context.private,
        &context.rows,
        6,
    );
    let a = store.issue_pairing_review(store.token(), &h, 6).unwrap();
    let h = store
        .finish_pairing_review(a, pairing_review::InventoryResult::Observed(native), 6)
        .unwrap();
    assert!(
        store
            .finish_pairing_profile_effect(
                delayed,
                Outcome::Created(LocalProfileId::new("created-2".into()).unwrap())
            )
            .is_err()
    );
    let a = store
        .issue_pairing_profile_lookup(store.token(), next.effect)
        .unwrap();
    store
        .finish_pairing_profile_effect(
            a,
            Outcome::Created(LocalProfileId::new("created-2".into()).unwrap()),
        )
        .unwrap();
    let before = f.scan();
    assert!(store.pairing_review(store.token(), &h).is_err());
    assert_eq!(f.scan(), before);
}

#[test]
fn a_new_intent_commits_native_creation_origin_even_when_all_visible_choices_match() {
    let mut results = Vec::new();
    for original in [
        OperationId::from_bytes([224; 16]),
        OperationId::from_bytes([225; 16]),
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (context, effect) = started_at(&mut store, original);
        store.cancel_pairing(store.token(), original).unwrap();
        let native = vec![local("Default", "Local"), local("created-1", "Remote 1")];
        let c = context.confirm(&mut store, &native, 3);
        prove(&mut store, effect);
        let op = store
            .stage_pairing(store.token(), OperationId::from_bytes([226; 16]), &c, 5)
            .unwrap();
        results.push((op.profiles, op.spaces, op.review_digest));
    }
    assert_eq!(results[0].0, results[1].0);
    assert_eq!(results[0].1, results[1].1);
    assert_ne!(results[0].2, results[1].2);
}

#[test]
fn the_open_native_creations_are_found_without_their_pairing() {
    use pairing::native_profiles::Stage;
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let open = |store: &Store<'_, '_>| -> Vec<(EffectId, Stage, Option<String>)> {
        store
            .open_pairing_profiles(store.token())
            .unwrap()
            .into_iter()
            .map(|effect| {
                (
                    effect.effect,
                    effect.stage,
                    effect.local.map(|id| id.as_str().to_owned()),
                )
            })
            .collect()
    };
    assert!(open(&store).is_empty());
    // One creation made a Profile, which the model does not hold.
    let (context, first) = started(&mut store);
    let created = (first, Stage::Created, Some("created-1".to_owned()));
    assert_eq!(open(&store), std::slice::from_ref(&created));
    // A second one is dispatched and has no answer. A name that is chosen
    // and not dispatched is not open yet.
    let native = vec![local("Default", "Local"), local("created-1", "Remote 1")];
    let c = context.confirm(&mut store, &native, 3);
    prove(&mut store, first);
    store
        .begin_pairing_keys(store.token(), parent(), &c, &context.private, 5)
        .unwrap();
    context.read_child(&mut store, 2);
    let a = store
        .issue_pairing_profile_names(store.token(), parent(), 2, "Profile")
        .unwrap();
    let second = store
        .finish_pairing_profile_names(
            a,
            Names {
                native,
                unavailable: vec![false; 51],
            },
        )
        .unwrap()
        .effect;
    assert_eq!(open(&store), std::slice::from_ref(&created));
    let _dispatched = store
        .issue_pairing_profile_create(store.token(), second)
        .unwrap();
    let pending = (second, Stage::Pending, None);
    assert_eq!(open(&store), [pending.clone(), created.clone()]);
    // The pairing is cancelled: both are still open, in a new mount too,
    // and the reading writes nothing.
    store.cancel_pairing(store.token(), parent()).unwrap();
    assert!(store.current_pairing(store.token()).unwrap().is_none());
    assert_eq!(open(&store), [pending.clone(), created.clone()]);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan().digest();
    assert_eq!(open(&store), [pending, created.clone()]);
    assert_eq!(f.scan().digest(), before);
    // The host says for good that the second one made nothing: it is open
    // no more.
    let a = store
        .issue_pairing_profile_lookup(store.token(), second)
        .unwrap();
    store
        .finish_pairing_profile_effect(a, Outcome::NotCreated)
        .unwrap();
    assert_eq!(open(&store), [created]);
}
