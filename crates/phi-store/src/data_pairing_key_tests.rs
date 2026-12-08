use super::pairing_operation_tests::confirmed;
use super::pairing_preview_tests::setup;
use super::*;
use pairing_review::{Choices, InventoryResult, NativeProfile};
use phi_core::{
    ids::ProfileUuid,
    keys::{DevicePrivateKey, SymmetricKey},
    pairing::profiles,
};

fn natives() -> Vec<NativeProfile> {
    vec![NativeProfile {
        id: LocalProfileId::new("Default".into()).unwrap(),
        name: "Local".into(),
        device_only: false,
    }]
}
pub(super) fn preview_registry(
    store: &mut Store<'_, '_>,
    proof: &registration::DeviceAuthorization,
    private: &DevicePrivateKey,
    rows: &[(ProfileUuid, Vec<u8>)],
    now: u64,
) -> pairing_preview::Handle {
    preview_registry_for_domain(
        store,
        proof,
        private,
        rows,
        now,
        OperationId::from_bytes([21; 16]),
    )
}
pub(super) fn preview_registry_for_domain(
    store: &mut Store<'_, '_>,
    proof: &registration::DeviceAuthorization,
    private: &DevicePrivateKey,
    rows: &[(ProfileUuid, Vec<u8>)],
    now: u64,
    domain: OperationId,
) -> pairing_preview::Handle {
    use base64::Engine;
    use pairing_preview::HttpResponse;
    let h = store
        .start_pairing_preview(store.token(), domain, proof, now)
        .unwrap();
    let a = store
        .issue_pairing_profile_list(store.token(), &h, now)
        .unwrap();
    let list: Vec<_> = rows
        .iter()
        .map(|(id, _)| serde_json::json!({"profile_uuid":id.as_str()}))
        .collect();
    store
        .finish_pairing_profile_list(
            a,
            HttpResponse {
                status: 200,
                body: &serde_json::to_vec(&list).unwrap(),
            },
            now,
        )
        .unwrap();
    for (i, (id, cipher)) in rows.iter().enumerate() {
        let a = store
            .issue_pairing_profile_key(store.token(), &h, i, now)
            .unwrap();
        let body = serde_json::to_vec(&serde_json::json!({"profile_uuid":id.as_str(),"profile_key_envelope":base64::engine::general_purpose::STANDARD.encode(cipher)})).unwrap();
        store
            .finish_pairing_profile_key(
                a,
                HttpResponse {
                    status: 200,
                    body: &body,
                },
                private,
                now,
            )
            .unwrap();
    }
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../compatibility/pairing-preview.json")).unwrap();
    let body: Vec<u8> = fixture["cases"][0]["responses"][0]
        .as_str()
        .unwrap()
        .as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect();
    let a = store.issue_pairing_page(store.token(), &h, now).unwrap();
    store
        .finish_pairing_page(
            a,
            HttpResponse {
                status: 200,
                body: &body,
            },
            private,
            now,
        )
        .unwrap();
    h
}
pub(super) fn confirm_registry(
    store: &mut Store<'_, '_>,
    proof: &registration::DeviceAuthorization,
    private: &DevicePrivateKey,
    rows: &[(ProfileUuid, Vec<u8>)],
    now: u64,
    native: &[NativeProfile],
    choices: Choices,
) -> pairing_review::Confirmation {
    let h = preview_registry(store, proof, private, rows, now);
    let a = store.issue_pairing_review(store.token(), &h, now).unwrap();
    let h = store
        .finish_pairing_review(a, InventoryResult::Observed(native.to_vec()), now)
        .unwrap();
    let c = store
        .choose_pairing(store.token(), &h, choices, now)
        .unwrap();
    let h = preview_registry(store, proof, private, rows, now + 1);
    let a = store
        .issue_pairing_confirmation(store.token(), &c, &h, now + 1)
        .unwrap();
    store
        .finish_pairing_confirmation(a, InventoryResult::Observed(native.to_vec()), now + 1)
        .unwrap()
}
fn refresh_domain(
    store: &mut Store<'_, '_>,
    proof: &registration::DeviceAuthorization,
    private: &DevicePrivateKey,
    ark: &SymmetricKey,
) {
    let envelope = phi_core::keys::profiles::seal(
        &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
        "phi",
        None,
        ark,
    )
    .unwrap();
    let a = store
        .issue_key_read(store.token(), OperationId::from_bytes([21; 16]), proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&envelope), private)
        .unwrap();
}

fn operation() -> OperationId {
    OperationId::from_bytes([81; 16])
}

#[test]
fn pairing_atomically_prepares_linked_key_children_and_requires_live_parent_permission() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, proof, ark) = setup(&mut store);
    let c = confirmed(&mut store, &proof, &private, &ark, 0);
    let parent = store
        .begin_pairing_keys(store.token(), operation(), &c, &private, 2)
        .unwrap();
    assert_eq!(parent.phase, pairing::Phase::KeysPrepared);
    let child = parent.profile_step(0).unwrap().key_operation;
    let a = store.issue_key_read(store.token(), child, &proof).unwrap();
    let cipher = phi_core::keys::profiles::seal(
        &phi_core::keys::SymmetricKey::from_bytes(&[47; 32]).unwrap(),
        "Profile",
        Some(true),
        &ark,
    )
    .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&cipher), &private)
        .unwrap();
    store
        .open_key_payload(store.token(), child, &proof, &private)
        .unwrap();
    let c = confirmed(&mut store, &proof, &private, &ark, 3);
    assert!(
        store
            .open_key_payload(store.token(), child, &proof, &private)
            .is_err()
    );
    store.cancel_pairing(store.token(), operation()).unwrap();
    assert!(
        store
            .begin_pairing_keys(store.token(), operation(), &c, &private, 5)
            .is_err()
    );
    // Cancellation keeps exact observation available, without restoring use.
    let read = store.issue_key_read(store.token(), child, &proof).unwrap();
    store
        .finish_key_read(read, key_effects::ReadResult::Envelope(&cipher), &private)
        .unwrap();
    assert!(
        store
            .open_key_payload(store.token(), child, &proof, &private)
            .is_err()
    );
    assert!(
        store
            .inspect_key_operation(store.token(), child)
            .unwrap()
            .unwrap()
            .cancelled
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .inspect_pairing(store.token(), operation())
            .unwrap()
            .unwrap()
            .phase,
        pairing::Phase::KeysCancelled
    );
}

#[test]
fn uncertain_create_reopens_to_read_then_exact_retry_and_reconfirms_its_own_created_profile() {
    use key_effects::{ReadResult, WriteResult};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, draft, proof, _) = setup(&mut store);
    let c = confirm_registry(
        &mut store,
        &proof,
        &private,
        &[],
        0,
        &natives(),
        Choices::default(),
    );
    let parent = store
        .begin_pairing_keys(store.token(), operation(), &c, &private, 2)
        .unwrap();
    assert!(matches!(
        parent.profiles[0],
        profiles::Decision::RegisterNew { .. }
    ));
    let step = parent.profile_step(0).unwrap();
    let a = store
        .issue_key_read(store.token(), step.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, ReadResult::Missing, &private)
        .unwrap();
    let write = store
        .issue_key_write(store.token(), step.key_operation, &proof)
        .unwrap();
    let cipher = write.envelope().to_vec();
    assert!(write.expected().is_none());
    drop(store); // Dispatch may have happened; the callback is intentionally lost.
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(store.finish_key_write(write, WriteResult::Applied).is_err());
    let (proof, ark) = super::registration_tests::authorize(&mut store, &draft, &private);
    refresh_domain(&mut store, &proof, &private, &ark);
    let a = store
        .issue_key_read(store.token(), step.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, ReadResult::Missing, &private)
        .unwrap();
    assert!(
        store
            .issue_key_write(store.token(), step.key_operation, &proof)
            .is_err()
    );
    let c = confirm_registry(
        &mut store,
        &proof,
        &private,
        &[],
        3,
        &natives(),
        Choices::default(),
    );
    let before = f.scan();
    assert_eq!(
        store
            .begin_pairing_keys(store.token(), operation(), &c, &private, 5)
            .unwrap(),
        parent
    );
    assert_eq!(f.scan(), before);
    let a = store
        .issue_key_read(store.token(), step.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, ReadResult::Missing, &private)
        .unwrap();
    let write = store
        .issue_key_write(store.token(), step.key_operation, &proof)
        .unwrap();
    assert_eq!(write.envelope(), cipher);
    store.finish_key_write(write, WriteResult::Applied).unwrap();
    assert!(
        store
            .open_key_payload(store.token(), step.key_operation, &proof, &private)
            .is_err()
    );
    let a = store
        .issue_key_read(store.token(), step.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, ReadResult::Envelope(&cipher), &private)
        .unwrap();
    store
        .open_key_payload(store.token(), step.key_operation, &proof, &private)
        .unwrap();

    // A fresh list now contains the created Default. The normal UI selects that
    // exact remote, and the owner recognizes only this retained operation's result.
    let c = confirm_registry(
        &mut store,
        &proof,
        &private,
        &[(step.remote.clone(), cipher.clone())],
        6,
        &natives(),
        Choices::default(),
    );
    let a = store
        .issue_key_read(store.token(), step.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, ReadResult::Envelope(&cipher), &private)
        .unwrap();
    assert!(
        store
            .open_key_payload(store.token(), step.key_operation, &proof, &private)
            .is_err()
    );
    let before = f.scan();
    assert_eq!(
        store
            .begin_pairing_keys(store.token(), operation(), &c, &private, 8)
            .unwrap(),
        parent
    );
    assert_eq!(f.scan(), before);
    assert!(
        store
            .open_key_payload(store.token(), step.key_operation, &proof, &private)
            .is_err()
    );
    let a = store
        .issue_key_read(store.token(), step.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, ReadResult::Envelope(&cipher), &private)
        .unwrap();
    store
        .open_key_payload(store.token(), step.key_operation, &proof, &private)
        .unwrap();
    for table in [
        "profile_mappings",
        "space_mappings",
        "host_effects",
        "sync_state",
    ] {
        assert_eq!(
            store
                .db
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}

#[test]
fn each_child_preparation_boundary_rolls_back_the_whole_batch_or_reopens_to_all_children() {
    for existing_intent in [false, true] {
        for failure in [
            Failure::PairingKey(0),
            Failure::PairingKey(1),
            Failure::Row,
            Failure::Sequence,
            Failure::Commit,
        ] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, _, proof, _) = setup(&mut store);
            store
                .db
                .execute(
                    "INSERT INTO profiles VALUES('work','work-guid','Work',NULL,NULL,0,0,0)",
                    [],
                )
                .unwrap();
            let mut native = natives();
            native.push(NativeProfile {
                id: LocalProfileId::new("work".into()).unwrap(),
                name: "Work".into(),
                device_only: false,
            });
            if existing_intent {
                let c = confirm_registry(
                    &mut store,
                    &proof,
                    &private,
                    &[],
                    0,
                    &native,
                    Choices::default(),
                );
                store
                    .stage_pairing(store.token(), operation(), &c, 2)
                    .unwrap();
            }
            let c = confirm_registry(
                &mut store,
                &proof,
                &private,
                &[],
                3,
                &native,
                Choices::default(),
            );
            let before = f.scan();
            store.failure = Some(failure);
            assert!(
                store
                    .begin_pairing_keys(store.token(), operation(), &c, &private, 5)
                    .is_err()
            );
            store.failure = None;
            if failure != Failure::Commit {
                assert_eq!(f.scan(), before);
                assert_eq!(
                    store
                        .db
                        .query_row(
                            "SELECT count(*) FROM lifecycle_journals WHERE kind=5",
                            [],
                            |r| r.get::<_, i64>(0)
                        )
                        .unwrap(),
                    0
                );
                assert!(
                    store
                        .validate_pairing_confirmation(store.token(), &c, 5)
                        .is_err()
                );
                let c = confirm_registry(
                    &mut store,
                    &proof,
                    &private,
                    &[],
                    6,
                    &native,
                    Choices::default(),
                );
                store
                    .begin_pairing_keys(store.token(), operation(), &c, &private, 8)
                    .unwrap();
            }
            drop(store);
            let store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(
                store
                    .inspect_pairing(store.token(), operation())
                    .unwrap()
                    .unwrap()
                    .phase,
                pairing::Phase::KeysPrepared
            );
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT count(*) FROM lifecycle_journals WHERE kind=5 AND format_version=2",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                2
            );
        }
    }
}

#[test]
fn failed_parent_cancellation_retires_all_children_and_late_callbacks_before_sqlite_writes() {
    use key_effects::{ReadResult, WriteResult};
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
        let (private, _, proof, _) = setup(&mut store);
        let c = confirm_registry(
            &mut store,
            &proof,
            &private,
            &[],
            0,
            &natives(),
            Choices::default(),
        );
        let parent = store
            .begin_pairing_keys(store.token(), operation(), &c, &private, 2)
            .unwrap();
        let child = parent.profile_step(0).unwrap().key_operation;
        let a = store.issue_key_read(store.token(), child, &proof).unwrap();
        store
            .finish_key_read(a, ReadResult::Missing, &private)
            .unwrap();
        let write = store.issue_key_write(store.token(), child, &proof).unwrap();
        let before = f.scan();
        store.failure = failure;
        let result = store.cancel_pairing(store.token(), operation());
        assert_eq!(result.is_err(), failure.is_some());
        store.failure = None;
        if matches!(failure, Some(Failure::Row | Failure::Sequence)) {
            assert_eq!(f.scan(), before);
        }
        assert!(store.finish_key_write(write, WriteResult::Applied).is_err());
        // A failed cancellation must be durably retried first. A committed
        // cancellation permits exact reads, but never ordinary writes.
        assert_eq!(
            store.issue_key_read(store.token(), child, &proof).is_err(),
            failure.is_some()
        );
        assert!(store.issue_key_write(store.token(), child, &proof).is_err());
        if failure != Some(Failure::Commit) {
            store.cancel_pairing(store.token(), operation()).unwrap();
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .inspect_pairing(store.token(), operation())
                .unwrap()
                .unwrap()
                .phase,
            pairing::Phase::KeysCancelled
        );
        assert!(
            store
                .inspect_key_operation(store.token(), child)
                .unwrap()
                .unwrap()
                .cancelled
        );
    }
}

#[test]
fn child_default_roles_follow_all_three_reviewed_profile_decisions() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, proof, ark) = setup(&mut store);
    store
        .db
        .execute(
            "INSERT INTO profiles VALUES('work','work-guid','Work',NULL,NULL,0,0,0)",
            [],
        )
        .unwrap();
    let mut native = natives();
    native.push(NativeProfile {
        id: LocalProfileId::new("work".into()).unwrap(),
        name: "Work".into(),
        device_only: false,
    });
    let rows: Vec<_> = [("default", true), ("other", false)]
        .into_iter()
        .map(|(id, d)| {
            (
                ProfileUuid::new(id.into()).unwrap(),
                phi_core::keys::profiles::seal(
                    &SymmetricKey::from_bytes(&[39; 32]).unwrap(),
                    id,
                    Some(d),
                    &ark,
                )
                .unwrap(),
            )
        })
        .collect();
    let mut choices = Choices::default();
    choices
        .remotes
        .insert(rows[1].0.clone(), profiles::RemoteChoice::CreateLocal);
    let c = confirm_registry(&mut store, &proof, &private, &rows, 0, &native, choices);
    let parent = store
        .begin_pairing_keys(store.token(), operation(), &c, &private, 2)
        .unwrap();
    let expected = [
        key_effects::Intent::Adopt {
            profile: rows[0].0.clone(),
            local_is_default: true,
        },
        key_effects::Intent::Register {
            name: "Work".into(),
            is_default: false,
        },
        key_effects::Intent::Adopt {
            profile: rows[1].0.clone(),
            local_is_default: false,
        },
    ];
    for (i, intent) in expected.iter().enumerate() {
        let step = parent.profile_step(i).unwrap();
        assert_eq!(
            &store
                .inspect_key_operation(store.token(), step.key_operation)
                .unwrap()
                .unwrap()
                .intent,
            intent
        );
        assert_eq!(step.native_effect.is_some(), i == 2);
    }
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.inspect_pairing(store.token(), operation()).unwrap(),
        Some(parent)
    );
}

#[test]
fn own_create_reconciliation_cannot_hide_unrelated_changes_or_reuse_stale_key_evidence() {
    use key_effects::ReadResult;
    for case in [
        "unrelated",
        "edited_registry",
        "unexpected_cipher",
        "not_fresh",
        "stale_callback",
        "same_name_other_id",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let c = confirm_registry(
            &mut store,
            &proof,
            &private,
            &[],
            0,
            &natives(),
            Choices::default(),
        );
        let parent = store
            .begin_pairing_keys(store.token(), operation(), &c, &private, 2)
            .unwrap();
        let step = parent.profile_step(0).unwrap();
        let a = store
            .issue_key_read(store.token(), step.key_operation, &proof)
            .unwrap();
        store
            .finish_key_read(a, ReadResult::Missing, &private)
            .unwrap();
        let write = store
            .issue_key_write(store.token(), step.key_operation, &proof)
            .unwrap();
        let cipher = write.envelope().to_vec();
        store
            .finish_key_write(write, key_effects::WriteResult::Applied)
            .unwrap();
        let stale = store
            .issue_key_read(store.token(), step.key_operation, &proof)
            .unwrap();
        let mut rows = vec![(step.remote.clone(), cipher.clone())];
        let mut choices = Choices::default();
        if case == "unrelated" {
            let id = ProfileUuid::new("other".into()).unwrap();
            rows.push((
                id.clone(),
                phi_core::keys::profiles::seal(
                    &SymmetricKey::from_bytes(&[38; 32]).unwrap(),
                    "Other",
                    Some(false),
                    &ark,
                )
                .unwrap(),
            ));
            choices
                .remotes
                .insert(id, profiles::RemoteChoice::CreateLocal);
        }
        if case == "edited_registry" {
            rows[0].1 = phi_core::keys::profiles::seal(
                &SymmetricKey::from_bytes(&[38; 32]).unwrap(),
                "Changed",
                Some(true),
                &ark,
            )
            .unwrap();
        }
        if case == "same_name_other_id" {
            rows[0].0 = ProfileUuid::new("other-default".into()).unwrap();
        }
        let c = confirm_registry(&mut store, &proof, &private, &rows, 3, &natives(), choices);
        if case == "stale_callback" {
            assert!(
                store
                    .finish_key_read(stale, ReadResult::Envelope(&cipher), &private)
                    .is_err()
            );
        } else if case != "not_fresh" {
            let a = store
                .issue_key_read(store.token(), step.key_operation, &proof)
                .unwrap();
            let bytes = if case == "unexpected_cipher" {
                phi_core::keys::profiles::seal(
                    &SymmetricKey::from_bytes(&[38; 32]).unwrap(),
                    "Local",
                    Some(true),
                    &ark,
                )
                .unwrap()
            } else {
                cipher.clone()
            };
            let r = store.finish_key_read(a, ReadResult::Envelope(&bytes), &private);
            assert_eq!(r.is_err(), case == "unexpected_cipher");
        }
        let before = f.scan();
        assert!(
            store
                .begin_pairing_keys(store.token(), operation(), &c, &private, 5)
                .is_err(),
            "{case}"
        );
        assert_eq!(f.scan(), before);
        assert!(
            store
                .open_key_payload(store.token(), step.key_operation, &proof, &private)
                .is_err()
        );
        assert!(
            store
                .issue_key_write(store.token(), step.key_operation, &proof)
                .is_err()
        );
    }
}

#[test]
fn cancellation_and_review_refresh_cannot_preserve_permissions_through_control_read_failure() {
    use key_effects::ReadResult;
    for action in ["parent", "child", "refresh", "local_edit", "authorization"] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, _) = setup(&mut store);
        let c = confirm_registry(
            &mut store,
            &proof,
            &private,
            &[],
            0,
            &natives(),
            Choices::default(),
        );
        let parent = store
            .begin_pairing_keys(store.token(), operation(), &c, &private, 2)
            .unwrap();
        let child = parent.profile_step(0).unwrap().key_operation;
        let a = store.issue_key_read(store.token(), child, &proof).unwrap();
        store
            .finish_key_read(a, ReadResult::Missing, &private)
            .unwrap();
        if action == "local_edit" {
            store
                .db
                .execute("UPDATE profiles SET guid='changed'", [])
                .unwrap();
        } else if action == "authorization" {
            store.failure = Some(Failure::Row);
            assert!(
                store
                    .issue_device_status(store.token(), proof.operation())
                    .is_err()
            );
            store.failure = None;
        } else {
            let db = Connection::open(f.dir.join("control.sqlite")).unwrap();
            db.execute_batch("ALTER TABLE control_meta RENAME TO unavailable_control")
                .unwrap();
            match action {
                "parent" => {
                    assert!(store.cancel_pairing(store.token(), operation()).is_err());
                }
                "child" => {
                    assert!(store.cancel_key_operation(store.token(), child).is_err());
                }
                "refresh" => {
                    assert!(
                        store
                            .start_pairing_preview(
                                store.token(),
                                OperationId::from_bytes([21; 16]),
                                &proof,
                                3
                            )
                            .is_err()
                    );
                }
                _ => unreachable!(),
            }
            db.execute_batch("ALTER TABLE unavailable_control RENAME TO control_meta")
                .unwrap();
        }
        let before = f.scan();
        assert!(
            store.issue_key_write(store.token(), child, &proof).is_err(),
            "{action}"
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn startup_refuses_missing_or_orphaned_children_and_cancelled_parent_with_live_child() {
    for change in [
        "parent_missing",
        "child_missing",
        "unknown_child_format",
        "cancelled_parent_live_child",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let c = confirmed(&mut store, &proof, &private, &ark, 0);
        store
            .begin_pairing_keys(store.token(), operation(), &c, &private, 2)
            .unwrap();
        let original: (Vec<u8>, Vec<u8>) = store
            .db
            .query_row(
                "SELECT evidence,decision_digest FROM lifecycle_journals WHERE kind=5",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        if change == "cancelled_parent_live_child" {
            store.cancel_pairing(store.token(), operation()).unwrap();
        }
        drop(store);
        let db = f.connection();
        match change {
            "parent_missing" => {
                db.execute("DELETE FROM lifecycle_journals WHERE kind=7", [])
                    .unwrap();
            }
            "child_missing" => {
                db.execute("DELETE FROM lifecycle_journals WHERE kind=5", [])
                    .unwrap();
            }
            "unknown_child_format" => {
                db.execute(
                    "UPDATE lifecycle_journals SET format_version=3 WHERE kind=5",
                    [],
                )
                .unwrap();
            }
            "cancelled_parent_live_child" => {
                db.execute("UPDATE lifecycle_journals SET evidence=?,decision_digest=?,outcome=NULL WHERE kind=5",params![original.0,original.1]).unwrap();
            }
            _ => unreachable!(),
        }
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{change}");
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn a_real_sqlite_abort_after_one_child_cancellation_rolls_back_the_entire_parent() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, proof, _) = setup(&mut store);
    store
        .db
        .execute(
            "INSERT INTO profiles VALUES('work','work-guid','Work',NULL,NULL,0,0,0)",
            [],
        )
        .unwrap();
    let mut native = natives();
    native.push(NativeProfile {
        id: LocalProfileId::new("work".into()).unwrap(),
        name: "Work".into(),
        device_only: false,
    });
    let c = confirm_registry(
        &mut store,
        &proof,
        &private,
        &[],
        0,
        &native,
        Choices::default(),
    );
    let parent = store
        .begin_pairing_keys(store.token(), operation(), &c, &private, 2)
        .unwrap();
    let second = parent.profile_step(1).unwrap().key_operation;
    let hex: String = second
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let before = f.scan();
    store.db.execute_batch(&format!("CREATE TRIGGER fail_child_cancel BEFORE UPDATE ON lifecycle_journals WHEN OLD.operation_uuid=X'{hex}' BEGIN SELECT RAISE(ABORT,'synthetic child cancellation failure'); END")).unwrap();
    assert!(store.cancel_pairing(store.token(), operation()).is_err());
    store
        .db
        .execute_batch("DROP TRIGGER fail_child_cancel")
        .unwrap();
    assert_eq!(f.scan(), before);
    for i in 0..2 {
        let child = parent.profile_step(i).unwrap().key_operation;
        assert!(
            !store
                .inspect_key_operation(store.token(), child)
                .unwrap()
                .unwrap()
                .cancelled
        );
        assert!(store.issue_key_read(store.token(), child, &proof).is_err());
    }
    store.cancel_pairing(store.token(), operation()).unwrap();
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .inspect_pairing(store.token(), operation())
            .unwrap()
            .unwrap()
            .phase,
        pairing::Phase::KeysCancelled
    );
    for i in 0..2 {
        assert!(
            store
                .inspect_key_operation(store.token(), parent.profile_step(i).unwrap().key_operation)
                .unwrap()
                .unwrap()
                .cancelled
        );
    }
}

#[test]
fn cancelled_pairing_create_settles_applied_or_missing_write_without_resuming_pairing() {
    use key_effects::{ReadResult, WriteResult};
    for arrived in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, draft, proof, _) = setup(&mut store);
        let c = confirm_registry(
            &mut store,
            &proof,
            &private,
            &[],
            0,
            &natives(),
            Choices::default(),
        );
        let parent = store
            .begin_pairing_keys(store.token(), operation(), &c, &private, 2)
            .unwrap();
        let child = parent.profile_step(0).unwrap().key_operation;
        let a = store.issue_key_read(store.token(), child, &proof).unwrap();
        store
            .finish_key_read(a, ReadResult::Missing, &private)
            .unwrap();
        let write = store.issue_key_write(store.token(), child, &proof).unwrap();
        let bytes = write.envelope().to_vec();
        store
            .finish_key_write(
                write,
                if arrived {
                    WriteResult::Applied
                } else {
                    WriteResult::Unavailable
                },
            )
            .unwrap();
        store.cancel_pairing(store.token(), operation()).unwrap();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let cleanup = OperationId::from_bytes([238; 16]);
        assert_eq!(
            store.stage_sync_cleanup(
                store.token(),
                cleanup,
                proof.operation(),
                cleanup::Mode::Reconfigure
            ),
            Err(Error::CleanupPendingKeyOperation(child))
        );
        let (proof, _) = super::registration_tests::authorize(&mut store, &draft, &private);
        if !arrived {
            let read = store.issue_key_read(store.token(), child, &proof).unwrap();
            store
                .finish_key_read(read, ReadResult::Missing, &private)
                .unwrap();
            assert!(store.issue_key_write(store.token(), child, &proof).is_err());
            let retry = store
                .retry_cancelled_key_create(store.token(), child, &proof)
                .unwrap();
            assert_eq!(retry.envelope(), bytes);
            store.finish_key_write(retry, WriteResult::Applied).unwrap();
        }
        let read = store.issue_key_read(store.token(), child, &proof).unwrap();
        store
            .finish_key_read(read, ReadResult::Envelope(&bytes), &private)
            .unwrap();
        assert!(
            store
                .open_key_payload(store.token(), child, &proof, &private)
                .is_err()
        );
        assert_eq!(
            store
                .inspect_pairing(store.token(), operation())
                .unwrap()
                .unwrap()
                .phase,
            pairing::Phase::KeysCancelled
        );
        store
            .stage_sync_cleanup(
                store.token(),
                cleanup,
                proof.operation(),
                cleanup::Mode::Reconfigure,
            )
            .unwrap();
        super::cleanup_tests::quiesce(&mut store, cleanup);
        store
            .retire_local_sync_metadata(store.token(), cleanup)
            .unwrap();
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
