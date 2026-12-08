type NativeHistoryRow = (
    Vec<u8>,
    Vec<u8>,
    i64,
    i64,
    i64,
    i64,
    Vec<u8>,
    Option<Vec<u8>>,
);
use super::*;
use crate::data::profile_deletion::{Observation, Start, Work as DeleteWork};

fn strong(identity: u8) -> Outcome {
    Outcome::CreatedIncarnation {
        local: LocalProfileId::new("created".into()).unwrap(),
        incarnation: [identity; 32],
    }
}
fn legacy_receipt(store: &Store<'_, '_>, effect: phi_core::ids::EffectId) {
    use sha2::{Digest, Sha256};
    let (parent,remote,mount,security,epoch,stage,request,response): NativeHistoryRow = store.db.query_row("SELECT operation_uuid,target_identity,mount_generation,security_generation,enrollment_epoch,stage,request,response FROM host_effects WHERE effect_uuid=?",[effect.as_bytes().as_slice()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?))).unwrap();
    let start = b"phi-pairing-native-profile-v2\0".len();
    assert!(request.starts_with(b"phi-pairing-native-profile-v2\0"));
    let length_at = start + 8;
    let length = u64::from_be_bytes(request[length_at..length_at + 8].try_into().unwrap()) as usize;
    let mut legacy = b"phi-pairing-native-profile-v1\0".to_vec();
    legacy.extend(&request[start..length_at + 8 + length]);
    let mut h = Sha256::new();
    h.update(b"phi-pairing-native-profile-record-v1\0");
    h.update(store.token().store.as_bytes());
    h.update(effect.as_bytes());
    h.update(parent);
    h.update((remote.len() as u64).to_be_bytes());
    h.update(remote);
    for n in [mount, security, epoch, stage] {
        h.update(n.to_be_bytes());
    }
    h.update(&legacy);
    h.update([u8::from(response.is_some())]);
    if let Some(response) = response {
        h.update(response);
    }
    legacy.extend(h.finalize());
    store
        .db
        .execute(
            "UPDATE host_effects SET request=? WHERE effect_uuid=?",
            params![legacy, effect.as_bytes().as_slice()],
        )
        .unwrap();
}

#[test]
fn pairing_native_legacy_receipts_keep_their_bytes_and_unknown_dispatch_gains_no_fake_reservation()
{
    for created in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let effect = prepared(&mut store);
        let a = store
            .issue_pairing_profile_create(store.token(), effect)
            .unwrap();
        if created {
            store
                .finish_pairing_profile_effect(
                    a,
                    Outcome::Created(LocalProfileId::new("created".into()).unwrap()),
                )
                .unwrap();
        }
        legacy_receipt(&store, effect);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let a = store
            .issue_pairing_profile_lookup(store.token(), effect)
            .unwrap();
        let before = f.scan();
        if created {
            store
                .finish_pairing_profile_effect(
                    a,
                    Outcome::Created(LocalProfileId::new("created".into()).unwrap()),
                )
                .unwrap();
            assert_eq!(before, f.scan());
        } else {
            assert_eq!(
                store
                    .finish_pairing_profile_effect(a, strong(8))
                    .unwrap()
                    .incarnation,
                Some([8; 32])
            );
            let request: Vec<u8> = store
                .db
                .query_row(
                    "SELECT request FROM host_effects WHERE effect_uuid=?",
                    [effect.as_bytes().as_slice()],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(request.starts_with(b"phi-pairing-native-profile-v2\0"));
            let p = b"phi-pairing-native-profile-v2\0".len() + 8;
            let n = u64::from_be_bytes(request[p..p + 8].try_into().unwrap()) as usize;
            assert_eq!(&request[p + 8 + n..p + 16 + n], &[0; 8]);
        }
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}

#[test]
fn pairing_native_incarnation_is_exact_across_restart_and_cannot_be_changed_or_dropped() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let effect = prepared(&mut store);
    let old = store
        .issue_pairing_profile_create(store.token(), effect)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(store.finish_pairing_profile_effect(old, strong(8)).is_err());
    let a = store
        .issue_pairing_profile_lookup(store.token(), effect)
        .unwrap();
    assert!(a.is_lookup());
    let exact = store.finish_pairing_profile_effect(a, strong(8)).unwrap();
    assert_eq!(exact.incarnation, Some([8; 32]));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .inspect_pairing_profile(store.token(), effect)
            .unwrap(),
        Some(exact.clone())
    );
    for wrong in [
        strong(9),
        Outcome::Created(exact.local.clone().unwrap()),
        Outcome::NotCreated,
    ] {
        let a = store
            .issue_pairing_profile_lookup(store.token(), effect)
            .unwrap();
        let before = f.scan();
        assert!(store.finish_pairing_profile_effect(a, wrong).is_err());
        assert_eq!(before, f.scan());
    }
    let a = store
        .issue_pairing_profile_lookup(store.token(), effect)
        .unwrap();
    assert_eq!(
        store.finish_pairing_profile_effect(a, strong(8)).unwrap(),
        exact
    );
}

#[test]
fn pairing_native_incarnation_receipt_faults_leave_unknown_or_exact_created() {
    for failure in [
        Some(Failure::Row),
        Some(Failure::Sequence),
        Some(Failure::Commit),
        None,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let effect = prepared(&mut store);
        let a = store
            .issue_pairing_profile_create(store.token(), effect)
            .unwrap();
        let before = f.scan();
        store.failure = failure;
        if failure.is_none() {
            store.db.execute_batch("CREATE TEMP TRIGGER pairing_native_identity_abort BEFORE UPDATE ON host_effects WHEN NEW.kind=1 AND NEW.stage=3 BEGIN SELECT RAISE(ABORT,'synthetic native identity failure'); END").unwrap();
        }
        assert!(store.finish_pairing_profile_effect(a, strong(8)).is_err());
        if failure != Some(Failure::Commit) {
            assert_eq!(before, f.scan());
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let a = store
            .issue_pairing_profile_lookup(store.token(), effect)
            .unwrap();
        assert!(a.is_lookup());
        assert_eq!(
            a.request().incarnation,
            (failure == Some(Failure::Commit)).then_some([8; 32])
        );
        let exact = store.finish_pairing_profile_effect(a, strong(8)).unwrap();
        assert_eq!(exact.incarnation, Some([8; 32]));
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}

#[test]
fn pairing_native_basename_reuse_requires_a_later_distinct_identity_and_preserves_the_old_delete() {
    for (identity, legacy) in [
        (None, false),
        (Some(8), false),
        (Some(9), false),
        (Some(9), true),
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        store.db.execute("INSERT INTO profiles(local_id,guid,availability,revision,scope) VALUES('created','old-guid',0,0,0)",[]).unwrap();
        let id = LocalProfileId::new("created".into()).unwrap();
        let delete_op = OperationId::from_bytes([159; 16]);
        let Start::Review(a) = store
            .request_local_profile_deletion(store.token(), delete_op, &id, 0)
            .unwrap()
        else {
            panic!()
        };
        let deleted = store
            .finish_profile_deletion_review_at(
                a,
                Observation::Absent {
                    local: id.clone(),
                    guid: "old-guid".into(),
                    incarnation: [8; 32],
                },
                0,
                100,
            )
            .unwrap();
        let (a, context) = ready_for(&mut store, 2, private, proof, ark);
        let effect = store.finish_pairing_profile_names(a, names()).unwrap();
        let a = store
            .issue_pairing_profile_create(store.token(), effect.effect)
            .unwrap();
        if legacy {
            legacy_receipt(&store, effect.effect);
        }
        let before = f.scan();
        let result = store.finish_pairing_profile_effect(
            a,
            identity.map_or_else(|| Outcome::Created(id.clone()), strong),
        );
        if identity != Some(9) || legacy {
            assert!(result.is_err());
            assert_eq!(before, f.scan());
            drop(store);
            assert!(Store::open(&mut control, &f.path).is_ok());
            continue;
        }
        let exact = result.unwrap();
        let native = vec![
            NativeProfile {
                id: id.clone(),
                name: effect.display_name.clone(),
                device_only: false,
            },
            NativeProfile {
                id: LocalProfileId::new("Default".into()).unwrap(),
                name: "Local".into(),
                device_only: false,
            },
        ];
        let mut choices = Choices::default();
        choices.remotes.insert(
            context.rows[1].0.clone(),
            profiles::RemoteChoice::Adopt(id.clone()),
        );
        let c = confirm_registry(
            &mut store,
            &context.proof,
            &context.private,
            &context.rows,
            3,
            &native,
            choices,
        );
        let a = store
            .issue_pairing_profile_lookup(store.token(), effect.effect)
            .unwrap();
        store.finish_pairing_profile_effect(a, strong(9)).unwrap();
        let p = store
            .begin_pairing_keys(store.token(), parent(), &c, &context.private, 5)
            .unwrap();
        for (ordinal, (_, envelope)) in context.rows.iter().enumerate() {
            let a = store
                .issue_key_read(
                    store.token(),
                    p.profile_step(ordinal).unwrap().key_operation,
                    &context.proof,
                )
                .unwrap();
            store
                .finish_key_read(
                    a,
                    key_effects::ReadResult::Envelope(envelope),
                    &context.private,
                )
                .unwrap();
        }
        let a = store
            .issue_pairing_profile_lookup(store.token(), effect.effect)
            .unwrap();
        store.finish_pairing_profile_effect(a, strong(9)).unwrap();
        let receipt = store
            .complete_pairing(store.token(), parent(), &context.private)
            .unwrap();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.receipt(store.token(), parent()).unwrap(),
            Some(receipt)
        );
        assert_eq!(
            store
                .inspect_pairing_profile(store.token(), effect.effect)
                .unwrap(),
            Some(exact)
        );
        let DeleteWork::Done(old) = store
            .issue_profile_deletion(store.token(), delete_op, 0)
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(old, deleted);
        assert!(
            pairing::native_profiles::unmaterialized(&store.db)
                .unwrap()
                .is_empty()
        );
    }
}
