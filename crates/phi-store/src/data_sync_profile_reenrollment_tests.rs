use super::*;
use crate::data::approval::{ListResult, OperationResult, PollResult, RequestStatus};
use phi_core::keys::{approval::PendingRequest, devices::Device, seal_device};

fn authorize_again(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    ark: &SymmetricKey,
) -> (DeviceAuthorization, SymmetricKey) {
    let approval = OperationId::from_bytes([210; 16]);
    let reg = OperationId::from_bytes([211; 16]);
    let public = private.public_key().unwrap();
    store
        .stage_approval(store.token(), approval, &public, "device", "mac")
        .unwrap();
    let a = store.issue_approval_list(store.token(), approval).unwrap();
    store
        .finish_approval_list(a, ListResult::Pending(&[]))
        .unwrap();
    let a = store
        .issue_approval_operation(store.token(), approval)
        .unwrap();
    store
        .finish_approval_operation(
            a,
            OperationResult::Receipt {
                operation: approval,
                request_id: "new-approval",
                cancelled: false,
            },
        )
        .unwrap();
    let grant = seal_device(ark.expose(), &public).unwrap();
    let a = store.issue_approval_poll(store.token(), approval).unwrap();
    store
        .finish_approval_poll(
            a,
            PollResult::Operation {
                cancelled: false,
                request: &PendingRequest {
                    request_id: "new-approval".into(),
                    public_key: public.as_bytes().to_vec(),
                },
                status: RequestStatus::Approved(&grant),
            },
        )
        .unwrap();
    store
        .stage_approval_registration(store.token(), reg, approval, private, "device", "mac")
        .unwrap();
    let a = store.issue_device_status(store.token(), reg).unwrap();
    store
        .finish_device_status(
            a,
            registration::StatusResult::Devices(&[Device {
                id: public.id(),
                public_key: public.as_bytes().to_vec(),
                status: "active".into(),
            }]),
        )
        .unwrap();
    let a = store.issue_device_envelope(store.token(), reg).unwrap();
    store
        .finish_device_envelope(a, registration::EnvelopeResult::Envelope(&grant), private)
        .unwrap()
        .unwrap()
}

fn confirm(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    rows: &[(phi_core::ids::ProfileUuid, Vec<u8>)],
    created: bool,
) -> pairing_review::Confirmation {
    let native = if created { super::rows() } else { inventory() };
    let InventoryResult::Observed(native) = native else {
        unreachable!()
    };
    let mut choices = pairing_review::Choices::default();
    choices.remotes.insert(
        rows[1].0.clone(),
        if created {
            phi_core::pairing::profiles::RemoteChoice::Adopt(local())
        } else {
            phi_core::pairing::profiles::RemoteChoice::CreateLocal
        },
    );
    let domain = OperationId::from_bytes([235; 16]);
    let h = pairing_key_tests::preview_registry_for_domain(store, proof, private, rows, 0, domain);
    let a = store.issue_pairing_review(store.token(), &h, 0).unwrap();
    let h = store
        .finish_pairing_review(a, InventoryResult::Observed(native.clone()), 0)
        .unwrap();
    let choice = store.choose_pairing(store.token(), &h, choices, 0).unwrap();
    let h = pairing_key_tests::preview_registry_for_domain(store, proof, private, rows, 1, domain);
    let a = store
        .issue_pairing_confirmation(store.token(), &choice, &h, 1)
        .unwrap();
    store
        .finish_pairing_confirmation(a, InventoryResult::Observed(native), 1)
        .unwrap()
}

#[test]
fn cross_replacement_runtime_to_pairing_after_reenrollment_retains_exact_old_instance_history() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let h = reserve_new(&mut store, &private, &proof, "a", operation());
    let a = store
        .issue_profile_claim_create(&h, operation(), &private, 0)
        .unwrap();
    let old_native = store
        .finish_profile_claim_create(a, create_result(8))
        .unwrap();
    let old_receipt = materialize(&mut store, &private, &h, operation(), false).unwrap();
    delete(&mut store, OperationId::from_bytes([159; 16]), 8);
    let DeleteWork::Done(deleted) = store
        .issue_profile_deletion(store.token(), OperationId::from_bytes([159; 16]), 0)
        .unwrap()
    else {
        panic!()
    };
    let account_key = store
        .open_authorized_ark(store.token(), &proof, &private)
        .unwrap();
    let cleanup_op = OperationId::from_bytes([233; 16]);
    let cleanup_receipt = cleanup_tests::completion_tests::cleanup_from(
        &mut store,
        cleanup_op,
        OperationId::from_bytes([191; 16]),
        cleanup::Mode::Reconfigure,
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (proof, ark) = authorize_again(&mut store, &private, &account_key);
    let domain = OperationId::from_bytes([235; 16]);
    store
        .stage_key_operation(
            store.token(),
            domain,
            &proof,
            &key_effects::Intent::PhiDomain,
            &private,
        )
        .unwrap();
    let a = store.issue_key_read(store.token(), domain, &proof).unwrap();
    let envelope = profiles::seal(
        &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
        "phi",
        None,
        &ark,
    )
    .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&envelope), &private)
        .unwrap();
    let rows = [("new-default", true), ("a", false)]
        .into_iter()
        .map(|(id, default)| {
            (
                phi_core::ids::ProfileUuid::new(id.into()).unwrap(),
                profiles::seal(
                    &SymmetricKey::from_bytes(&[38; 32]).unwrap(),
                    "Replacement",
                    Some(default),
                    &ark,
                )
                .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let parent = OperationId::from_bytes([236; 16]);
    let c = confirm(&mut store, &private, &proof, &rows, false);
    let p = store
        .begin_pairing_keys(store.token(), parent, &c, &private, 2)
        .unwrap();
    let a = store
        .issue_key_read(
            store.token(),
            p.profile_step(1).unwrap().key_operation,
            &proof,
        )
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&rows[1].1), &private)
        .unwrap();
    let a = store
        .issue_pairing_profile_names(store.token(), parent, 1, "Profile")
        .unwrap();
    let flags = vec![false; a.candidates().len()];
    let InventoryResult::Observed(native) = inventory() else {
        unreachable!()
    };
    let effect = store
        .finish_pairing_profile_names(
            a,
            pairing::native_profiles::Names {
                native,
                unavailable: flags,
            },
        )
        .unwrap();
    let a = store
        .issue_pairing_profile_create(store.token(), effect.effect)
        .unwrap();
    let before = f.scan();
    assert!(
        store
            .finish_pairing_profile_effect(
                a,
                pairing::native_profiles::Outcome::CreatedIncarnation {
                    local: local(),
                    incarnation: [8; 32]
                }
            )
            .is_err()
    );
    assert_eq!(before, f.scan());
    let result = || pairing::native_profiles::Outcome::CreatedIncarnation {
        local: local(),
        incarnation: [9; 32],
    };
    let a = store
        .issue_pairing_profile_lookup(store.token(), effect.effect)
        .unwrap();
    let new_native = store.finish_pairing_profile_effect(a, result()).unwrap();
    let c = confirm(&mut store, &private, &proof, &rows, true);
    let a = store
        .issue_pairing_profile_lookup(store.token(), effect.effect)
        .unwrap();
    store.finish_pairing_profile_effect(a, result()).unwrap();
    let p = store
        .begin_pairing_keys(store.token(), parent, &c, &private, 2)
        .unwrap();
    for (ordinal, (_, envelope)) in rows.iter().enumerate() {
        let a = store
            .issue_key_read(
                store.token(),
                p.profile_step(ordinal).unwrap().key_operation,
                &proof,
            )
            .unwrap();
        store
            .finish_key_read(a, key_effects::ReadResult::Envelope(envelope), &private)
            .unwrap();
    }
    let a = store
        .issue_pairing_profile_lookup(store.token(), effect.effect)
        .unwrap();
    store.finish_pairing_profile_effect(a, result()).unwrap();
    let receipt = store
        .complete_pairing(store.token(), parent, &private)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.receipt(store.token(), operation()).unwrap(),
        Some(old_receipt)
    );
    assert_eq!(store.receipt(store.token(), parent).unwrap(), Some(receipt));
    assert_eq!(
        store
            .complete_sync_cleanup(store.token(), cleanup_op)
            .unwrap(),
        cleanup_receipt
    );
    assert_eq!(
        store
            .inspect_profile_claim_native(store.token(), operation())
            .unwrap(),
        old_native
    );
    assert_eq!(
        store
            .inspect_pairing_profile(store.token(), effect.effect)
            .unwrap(),
        Some(new_native)
    );
    let global: Vec<u8> = store
        .db
        .query_row(
            "SELECT global_uuid FROM profile_mappings WHERE local_id='Profile 1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(global, b"a");
    let DeleteWork::Done(retained_delete) = store
        .issue_profile_deletion(store.token(), OperationId::from_bytes([159; 16]), 0)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(retained_delete, deleted);
}
