type NativeHistoryRow = (Vec<u8>, Vec<u8>, i64, i64, i64, i64, Vec<u8>, Vec<u8>);
use super::*;
use crate::data::profile_deletion::{Observation, Start};

fn strong() -> Outcome {
    Outcome::CreatedIncarnation {
        local: LocalProfileId::new("created-1".into()).unwrap(),
        incarnation: [41; 32],
    }
}
fn prove_strong(store: &mut Store<'_, '_>, effect: EffectId) {
    let a = store
        .issue_pairing_profile_lookup(store.token(), effect)
        .unwrap();
    store.finish_pairing_profile_effect(a, strong()).unwrap();
}
fn ready(store: &mut Store<'_, '_>, cancel: bool) -> (Context, EffectId) {
    let (mut context, effect) = started_with_identity(store, parent(), Some(41), 2);
    if cancel {
        store.cancel_pairing(store.token(), parent()).unwrap();
        context.operation = OperationId::from_bytes([225; 16]);
    }
    let native = vec![local("Default", "Local"), local("created-1", "Remote 1")];
    let c = context.confirm(store, &native, 3);
    prove_strong(store, effect);
    store
        .begin_pairing_keys(store.token(), context.operation, &c, &context.private, 5)
        .unwrap();
    for ordinal in 0..2 {
        context.read_child(store, ordinal);
    }
    prove_strong(store, effect);
    (context, effect)
}
fn guid(store: &Store<'_, '_>) -> Option<String> {
    store
        .db
        .query_row(
            "SELECT guid FROM profiles WHERE local_id='created-1'",
            [],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
}
fn delete_created(store: &mut Store<'_, '_>) {
    let id = LocalProfileId::new("created-1".into()).unwrap();
    let guid = guid(store).unwrap();
    let Start::Review(a) = store
        .request_local_profile_deletion(store.token(), OperationId::from_bytes([159; 16]), &id, 0)
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_profile_deletion_review_at(
            a,
            Observation::Absent {
                local: id,
                guid,
                incarnation: [41; 32],
            },
            0,
            100,
        )
        .unwrap();
}

pub(in crate::data::tests) struct CreatedFixture {
    pub private: DevicePrivateKey,
    pub proof: registration::DeviceAuthorization,
    pub parent: OperationId,
    pub receipt: phi_core::commands::Outcome,
    pub effect: pairing::native_profiles::Effect,
}
pub(in crate::data::tests) fn completed_and_deleted(
    store: &mut Store<'_, '_>,
    cancel: bool,
) -> CreatedFixture {
    let (context, effect) = ready(store, cancel);
    let receipt = store
        .complete_pairing(store.token(), context.operation, &context.private)
        .unwrap();
    delete_created(store);
    CreatedFixture {
        private: context.private,
        proof: context.proof,
        parent: context.operation,
        receipt,
        effect: store
            .inspect_pairing_profile(store.token(), effect)
            .unwrap()
            .unwrap(),
    }
}

// Deliberately recompute the framing checksum so these cases test provenance,
// not merely detection of an accidental byte flip.
fn rewrite_proof(store: &Store<'_, '_>, effect: EffectId, change: &str) {
    use sha2::{Digest, Sha256};
    let (parent,remote,mount,security,epoch,stage,mut request,mut response): NativeHistoryRow = store.db.query_row("SELECT operation_uuid,target_identity,mount_generation,security_generation,enrollment_epoch,stage,request,response FROM host_effects WHERE effect_uuid=?",[effect.as_bytes().as_slice()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?))).unwrap();
    request.truncate(request.len() - 32);
    let name_len_at = b"phi-pairing-native-profile-v2\0".len() + 8;
    let name_len =
        u64::from_be_bytes(request[name_len_at..name_len_at + 8].try_into().unwrap()) as usize;
    let reservation = name_len_at + 8 + name_len;
    let binding = reservation + 8;
    assert_eq!(request[binding], 1);
    match change {
        "drop" => {
            request.truncate(binding + 1);
            request[binding] = 0;
        }
        "parent" => request[binding + 1..binding + 17].fill(224),
        "ordinal" => request[binding + 17..binding + 25].fill(0),
        "revision" => request[binding + 25..binding + 33].fill(0),
        "reservation" => {
            let bytes = request[binding + 25..binding + 33].to_vec();
            request[reservation..reservation + 8].copy_from_slice(&bytes);
        }
        "native" => {
            let size = response.len();
            response[size - 32..].fill(42);
        }
        _ => panic!(),
    }
    let mut h = Sha256::new();
    h.update(b"phi-pairing-native-profile-record-v2\0");
    h.update(store.token().store.as_bytes());
    h.update(effect.as_bytes());
    h.update(parent);
    h.update((remote.len() as u64).to_be_bytes());
    h.update(remote);
    for n in [mount, security, epoch, stage] {
        h.update(n.to_be_bytes());
    }
    h.update(&request);
    h.update([1]);
    h.update(&response);
    request.extend(h.finalize());
    store
        .db
        .execute(
            "UPDATE host_effects SET request=?,response=? WHERE effect_uuid=?",
            params![request, response, effect.as_bytes().as_slice()],
        )
        .unwrap();
}

#[test]
fn pairing_materialization_rehashed_wrong_links_and_deleted_native_identity_refuse_mount() {
    for change in [
        "drop",
        "parent",
        "ordinal",
        "revision",
        "reservation",
        "native",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (context, effect) = ready(&mut store, true);
        store
            .complete_pairing(store.token(), context.operation, &context.private)
            .unwrap();
        if change == "native" {
            delete_created(&mut store);
        }
        rewrite_proof(&store, effect, change);
        let before = f.scan();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{change}");
        assert_eq!(before, f.scan());
    }
}

#[test]
fn pairing_materialization_before_first_pull_never_accepts_a_server_cursor_or_missing_physical_proof()
 {
    for sql in [
        "UPDATE entity_cursors SET server_id='fabricated',server_version=1 WHERE kind=6",
        "UPDATE entity_cursors SET pending_delete=1 WHERE kind=6",
        "UPDATE entity_cursors SET kind=2 WHERE kind=6",
        "UPDATE entity_cursors SET deleted_before_publish=1,deleted_at_ms=100 WHERE kind=6",
        "DELETE FROM host_effects WHERE kind=4; DELETE FROM lifecycle_journals WHERE kind=13",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (context, _) = ready(&mut store, false);
        store
            .complete_pairing(store.token(), context.operation, &context.private)
            .unwrap();
        delete_created(&mut store);
        store.db.execute_batch(sql).unwrap();
        let before = f.scan();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(before, f.scan());
    }
}

#[test]
fn pairing_materialization_binds_the_actual_completing_parent_and_native_identity_atomically() {
    for cancel in [false, true] {
        for (failure, sql_fault) in [
            (None, false),
            (Some(Failure::Row), false),
            (Some(Failure::Sequence), false),
            (Some(Failure::Commit), false),
            (None, true),
        ] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (context, effect) = ready(&mut store, cancel);
            let exact = store
                .inspect_pairing_profile(store.token(), effect)
                .unwrap()
                .unwrap();
            let before = f.scan();
            store.failure = failure;
            if sql_fault {
                store.db.execute_batch("CREATE TEMP TRIGGER materialization_abort BEFORE UPDATE ON host_effects WHEN NEW.kind=1 AND NEW.stage=3 BEGIN SELECT RAISE(ABORT,'synthetic materialization failure'); END").unwrap();
            }
            let result = store.complete_pairing(store.token(), context.operation, &context.private);
            assert_eq!(
                result.is_ok(),
                failure.is_none() && !sql_fault,
                "{cancel} {failure:?} {sql_fault}: {result:?}"
            );
            let committed = !sql_fault && (failure.is_none() || failure == Some(Failure::Commit));
            if !committed {
                assert_eq!(before, f.scan());
            }
            drop(store);
            let store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(
                store
                    .inspect_pairing_profile(store.token(), effect)
                    .unwrap(),
                Some(exact)
            );
            assert_eq!(
                store
                    .receipt(store.token(), context.operation)
                    .unwrap()
                    .is_some(),
                committed
            );
            assert_eq!(guid(&store).is_some(), committed);
            if let Some(guid) = guid(&store) {
                assert_eq!(
                    guid,
                    phi_core::ids::generate_local_profile_guid(
                        store.token().store,
                        context.operation,
                        1
                    )
                );
                let proof = pairing::native_profiles::materialized_incarnation(
                    &store.db,
                    "created-1",
                    &guid,
                )
                .unwrap()
                .unwrap();
                assert_eq!(proof.incarnation, [41; 32]);
                assert_eq!(proof.profile, context.rows[1].0);
                assert!(proof.reservation_revision > 0);
                assert!(
                    pairing::native_profiles::unmaterialized(&store.db)
                        .unwrap()
                        .is_empty()
                );
            } else {
                assert_eq!(
                    pairing::native_profiles::unmaterialized(&store.db)
                        .unwrap()
                        .len(),
                    1
                );
            }
        }
    }
}

#[test]
fn pairing_materialization_survives_physical_absence_without_reviving_old_creation_inventory() {
    for cancel in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (mut context, effect) = ready(&mut store, cancel);
        let receipt = store
            .complete_pairing(store.token(), context.operation, &context.private)
            .unwrap();
        let guid = guid(&store).unwrap();
        let id = LocalProfileId::new("created-1".into()).unwrap();
        let op = OperationId::from_bytes([159; 16]);
        let Start::Review(a) = store
            .request_local_profile_deletion(store.token(), op, &id, 0)
            .unwrap()
        else {
            panic!()
        };
        store
            .finish_profile_deletion_review_at(
                a,
                Observation::Absent {
                    local: id,
                    guid: guid.clone(),
                    incarnation: [41; 32],
                },
                0,
                100,
            )
            .unwrap();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.receipt(store.token(), context.operation).unwrap(),
            Some(receipt)
        );
        assert!(
            pairing::native_profiles::unmaterialized(&store.db)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            pairing::native_profiles::materialized_incarnation(&store.db, "created-1", &guid)
                .unwrap()
                .unwrap()
                .incarnation,
            [41; 32]
        );
        prove_strong(&mut store, effect);
        assert!(
            pairing::native_profiles::unmaterialized(&store.db)
                .unwrap()
                .is_empty()
        );
        // Physical completion before any server birthday grants no publish
        // association. The first real full replay decides never-published state.
        assert!(
            store
                .sync_state(store.token())
                .unwrap()
                .unwrap()
                .birthday
                .is_none()
        );
        let pending: (i64,i64,Option<i64>) = store.db.query_row("SELECT server_version,deleted_before_publish,deleted_at_ms FROM entity_cursors WHERE kind=6 AND identity=?",[context.rows[1].0.as_bytes()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!(pending, (0, 0, None));
        context.refresh(&mut store);
        let h = sync_tests::begin(&mut store, &context.private, &context.proof);
        sync_tests::finish(
            &mut store,
            &h,
            &context.private,
            &sync_tests::page(b"first-real-pull", false, &[]),
        )
        .unwrap();
        store.end_sync_round(store.token(), &h, 0).unwrap();
        let completed: (i64,i64,Option<i64>) = store.db.query_row("SELECT server_version,deleted_before_publish,deleted_at_ms FROM entity_cursors WHERE kind=6 AND identity=?",[context.rows[1].0.as_bytes()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!(completed, (0, 1, Some(1000)));
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}
