use super::{pairing_key_tests::confirm_registry, pairing_preview_tests::setup, *};
use phi_core::{
    ids::ProfileUuid,
    keys::{DevicePrivateKey, SymmetricKey},
};

fn operation() -> OperationId {
    OperationId::from_bytes([229; 16])
}
pub(super) fn prepared(store: &mut Store<'_, '_>) -> DevicePrivateKey {
    prepared_choices(store, Default::default())
}
fn prepared_choices(
    store: &mut Store<'_, '_>,
    choices: pairing_review::Choices,
) -> DevicePrivateKey {
    prepared_with_key(
        store,
        choices,
        DevicePrivateKey::from_bytes(&[101; 32]).unwrap(),
    )
}
pub(super) fn prepared_with_key(
    store: &mut Store<'_, '_>,
    choices: pairing_review::Choices,
    private: DevicePrivateKey,
) -> DevicePrivateKey {
    let (private, _, proof, ark) = pairing_preview_tests::setup_with_key(store, private);
    prepare_joined(store, choices, private, &proof, &ark)
}
/// The pairing steps after the device has joined the account (bootstrap,
/// registration, authorization and the domain key), up to completion.
pub(super) fn prepare_joined(
    store: &mut Store<'_, '_>,
    choices: pairing_review::Choices,
    private: DevicePrivateKey,
    proof: &registration::DeviceAuthorization,
    ark: &SymmetricKey,
) -> DevicePrivateKey {
    let (proof, ark) = (proof.clone(), ark);
    let body = phi_core::keys::profiles::seal(
        &SymmetricKey::from_bytes(&[39; 32]).unwrap(),
        "Account",
        Some(true),
        ark,
    )
    .unwrap();
    let rows = vec![(
        ProfileUuid::new("account-default".into()).unwrap(),
        body.clone(),
    )];
    let native = vec![pairing_review::NativeProfile {
        id: LocalProfileId::new("Default".into()).unwrap(),
        name: "Local".into(),
    }];
    let c = confirm_registry(store, &proof, &private, &rows, 0, &native, choices);
    let parent = store
        .begin_pairing_keys(store.token(), operation(), &c, &private, 2)
        .unwrap();
    let a = store
        .issue_key_read(
            store.token(),
            parent.profile_step(0).unwrap().key_operation,
            &proof,
        )
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&body), &private)
        .unwrap();
    private
}

#[test]
fn registered_profile_requires_post_effect_review_before_final_mapping_and_retains_mint_origin() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, proof, _) = setup(&mut store);
    let native = vec![pairing_review::NativeProfile {
        id: LocalProfileId::new("Default".into()).unwrap(),
        name: "Local".into(),
    }];
    let c = confirm_registry(
        &mut store,
        &proof,
        &private,
        &[],
        0,
        &native,
        Default::default(),
    );
    let parent = store
        .begin_pairing_keys(store.token(), operation(), &c, &private, 2)
        .unwrap();
    let step = parent.profile_step(0).unwrap();
    let a = store
        .issue_key_read(store.token(), step.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Missing, &private)
        .unwrap();
    let a = store
        .issue_key_write(store.token(), step.key_operation, &proof)
        .unwrap();
    let body = a.envelope().to_vec();
    store
        .finish_key_write(a, key_effects::WriteResult::Applied)
        .unwrap();
    let a = store
        .issue_key_read(store.token(), step.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&body), &private)
        .unwrap();
    let before = f.scan();
    assert!(
        store
            .complete_pairing(store.token(), operation(), &private)
            .is_err()
    );
    assert_eq!(f.scan(), before);
    let c = confirm_registry(
        &mut store,
        &proof,
        &private,
        &[(step.remote.clone(), body.clone())],
        3,
        &native,
        Default::default(),
    );
    let a = store
        .issue_key_read(store.token(), step.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&body), &private)
        .unwrap();
    store
        .begin_pairing_keys(store.token(), operation(), &c, &private, 5)
        .unwrap();
    let a = store
        .issue_key_read(store.token(), step.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&body), &private)
        .unwrap();
    let result = store
        .complete_pairing(store.token(), operation(), &private)
        .unwrap();
    let (id, rev, provenance): (Vec<u8>, i64, i64) = store
        .db
        .query_row(
            "SELECT global_uuid,mapping_revision,provenance FROM profile_mappings",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(id, step.remote.as_bytes());
    assert_eq!(rev, result.revision().get());
    assert_eq!(provenance, 2);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

fn add_space(store: &Store<'_, '_>) {
    let date = LocalTimestamp::from_unix_milliseconds(10).encode();
    store
        .db
        .execute(
            "INSERT INTO spaces VALUES('work','Default','Local work','#123456','x',3,1,?,?,0,0)",
            params![date, date],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO space_preferences VALUES('work','theme','Local theme',NULL)",
            [],
        )
        .unwrap();
}

fn prepared_existing_space(store: &mut Store<'_, '_>, add_as_new: bool) -> DevicePrivateKey {
    use super::pairing_review_tests::{complete_preview, inventory};
    use phi_core::{ids::SpaceUuid, pairing::spaces::Assignment};
    let (private, _, proof, ark) = setup(store);
    let p = complete_preview(store, &proof, &private, &ark, 0);
    let a = store.issue_pairing_review(store.token(), &p, 0).unwrap();
    let review = store.finish_pairing_review(a, inventory(), 0).unwrap();
    let mut choices = pairing_review::Choices::default();
    choices.spaces.insert(
        SpaceRef::Space(LocalSpaceId::new("work".into()).unwrap()),
        if add_as_new {
            Assignment::AddAsNew
        } else {
            Assignment::Existing(SpaceUuid::new("s1".into()).unwrap())
        },
    );
    let choice = store
        .choose_pairing(store.token(), &review, choices, 0)
        .unwrap();
    let p = complete_preview(store, &proof, &private, &ark, 1);
    let a = store
        .issue_pairing_confirmation(store.token(), &choice, &p, 1)
        .unwrap();
    let c = store
        .finish_pairing_confirmation(a, inventory(), 1)
        .unwrap();
    let parent = store
        .begin_pairing_keys(store.token(), operation(), &c, &private, 2)
        .unwrap();
    let body = phi_core::keys::profiles::seal(
        &SymmetricKey::from_bytes(&[44; 32]).unwrap(),
        "Old name",
        Some(true),
        &ark,
    )
    .unwrap();
    let a = store
        .issue_key_read(
            store.token(),
            parent.profile_step(0).unwrap().key_operation,
            &proof,
        )
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&body), &private)
        .unwrap();
    private
}

#[test]
fn final_space_mapping_keeps_exact_bindings_replaces_only_absent_targets_and_respects_other_claims()
{
    for case in [
        "new",
        "same",
        "absent",
        "add_as_new",
        "default_claim",
        "unknown_mint",
        "bad_provenance",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        add_space(&store);
        match case {
            "new" => {}
            "default_claim" => {
                store
                    .db
                    .execute(
                        "INSERT INTO space_mappings VALUES(0,'',CAST('s1' AS BLOB),0,0)",
                        [],
                    )
                    .unwrap();
            }
            _ => {
                store
                    .db
                    .execute(
                        "INSERT INTO space_mappings VALUES(1,'work',?,0,?)",
                        params![
                            if case == "absent" {
                                b"old".as_slice()
                            } else {
                                b"s1".as_slice()
                            },
                            if case == "unknown_mint" {
                                2
                            } else if case == "bad_provenance" {
                                99
                            } else {
                                0
                            }
                        ],
                    )
                    .unwrap();
            }
        }
        let private = prepared_existing_space(&mut store, case == "add_as_new");
        let before = f.scan();
        let result = store.complete_pairing(store.token(), operation(), &private);
        let allowed = matches!(case, "new" | "same" | "absent");
        assert_eq!(result.is_ok(), allowed, "{case}: {result:?}");
        if !allowed {
            assert_eq!(f.scan(), before);
            continue;
        }
        let (id,rev,origin):(Vec<u8>,i64,i64)=store.db.query_row("SELECT global_uuid,mapping_revision,provenance FROM space_mappings WHERE local_ref_id='work'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!(id, b"s1");
        assert_eq!(
            (rev, origin),
            if case == "same" {
                (0, 0)
            } else {
                (result.unwrap().revision().get(), 1)
            }
        );
        let name: String = store
            .db
            .query_row("SELECT name FROM spaces WHERE local_id='work'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(name, "Local work");
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn final_mapping_refuses_to_change_an_established_pin_owner_and_rolls_back_other_bindings() {
    let f = super::pins::cursors::established(2, false);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let private = prepared_existing_space(&mut store, false);
    let before = f.scan();
    assert!(
        store
            .complete_pairing(store.token(), operation(), &private)
            .is_err()
    );
    assert_eq!(f.scan(), before);
    assert!(store.receipt(store.token(), operation()).unwrap().is_none());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn final_space_mint_is_atomic_with_profiles_and_does_not_land_preview_content() {
    use phi_core::pairing::spaces::Assignment;
    for failure in [
        None,
        Some(Failure::PairingMapping(1)),
        Some(Failure::Receipt),
        Some(Failure::Commit),
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        add_space(&store);
        let mut choices = pairing_review::Choices::default();
        choices.spaces.insert(
            SpaceRef::Space(LocalSpaceId::new("work".into()).unwrap()),
            Assignment::AddAsNew,
        );
        let private = prepared_choices(&mut store, choices);
        let before = f.scan();
        store.failure = failure;
        let result = store.complete_pairing(store.token(), operation(), &private);
        assert_eq!(result.is_ok(), failure.is_none(), "{failure:?}: {result:?}");
        if failure.is_some() && failure != Some(Failure::Commit) {
            assert_eq!(f.scan(), before);
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if failure.is_none() || failure == Some(Failure::Commit) {
            let result = store
                .complete_pairing(store.token(), operation(), &private)
                .unwrap();
            let (id, revision, provenance): (Vec<u8>, i64, i64) = store
                .db
                .query_row(
                    "SELECT global_uuid,mapping_revision,provenance FROM space_mappings",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert_eq!(
                id,
                phi_core::ids::generate_space_uuid(store.token().store, operation(), 0).as_bytes()
            );
            assert_eq!(revision, result.revision().get());
            assert_eq!(provenance, 2);
            let name: String = store
                .db
                .query_row("SELECT name FROM spaces WHERE local_id='work'", [], |r| {
                    r.get(0)
                })
                .unwrap();
            let theme: String = store
                .db
                .query_row(
                    "SELECT text_value FROM space_preferences WHERE space_id='work'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(name, "Local work");
            assert_eq!(theme, "Local theme");
            store
                .db
                .execute("UPDATE space_mappings SET provenance=1", [])
                .unwrap();
            drop(store);
            let before = f.scan();
            assert!(Store::open(&mut control, &f.path).is_err());
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn final_pairing_requires_current_review_keys_and_original_owner() {
    for case in [
        "cancel",
        "review",
        "key_permission",
        "local_change",
        "key_identity",
        "remount",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let private = prepared(&mut store);
        match case {
            "cancel" => {
                store.cancel_pairing(store.token(), operation()).unwrap();
            }
            "review" => {
                store.retire_pairing_confirmation(store.token()).unwrap();
            }
            "key_permission" => {
                store.retire_pairing_key_handles().unwrap();
            }
            "local_change" => {
                store
                    .db
                    .execute("UPDATE profiles SET display_name='Changed'", [])
                    .unwrap();
            }
            "key_identity" => {}
            "remount" => {
                drop(store);
                store = Store::open(&mut control, &f.path).unwrap();
            }
            _ => unreachable!(),
        }
        let other = DevicePrivateKey::generate().unwrap();
        let before = f.scan();
        assert!(
            store
                .complete_pairing(
                    store.token(),
                    operation(),
                    if case == "key_identity" {
                        &other
                    } else {
                        &private
                    }
                )
                .is_err(),
            "{case}"
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn completed_pairing_cannot_cancel_or_dispatch_children() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let private = prepared(&mut store);
    store
        .complete_pairing(store.token(), operation(), &private)
        .unwrap();
    let before = f.scan();
    assert!(store.cancel_pairing(store.token(), operation()).is_err());
    assert!(
        store
            .pairing_key_readable(store.token(), operation())
            .is_err()
    );
    assert!(
        store
            .pairing_key_writable(store.token(), operation())
            .is_err()
    );
    assert_eq!(
        store
            .inspect_pairing(store.token(), operation())
            .unwrap()
            .unwrap()
            .phase,
        pairing::Phase::Completed
    );
    assert_eq!(f.scan(), before);
}

#[test]
fn final_profile_bindings_preserve_exact_existing_claims_and_refuse_conflicts_or_unknown_origins() {
    for case in [
        "same",
        "different",
        "other_claim",
        "unknown_origin",
        "future_revision",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if case == "other_claim" {
            store
                .db
                .execute(
                    "INSERT INTO profiles VALUES('Other','other-guid',NULL,NULL,NULL,1,0)",
                    [],
                )
                .unwrap();
        }
        store
            .db
            .execute(
                "INSERT INTO profile_mappings VALUES(?,?,?,?)",
                params![
                    if case == "other_claim" {
                        "Other"
                    } else {
                        "Default"
                    },
                    if case == "different" {
                        b"other".as_slice()
                    } else {
                        b"account-default".as_slice()
                    },
                    if case == "future_revision" { 9999 } else { 0 },
                    if case == "unknown_origin" { 2 } else { 0 }
                ],
            )
            .unwrap();
        let private = prepared(&mut store);
        let before = f.scan();
        let result = store.complete_pairing(store.token(), operation(), &private);
        assert_eq!(result.is_ok(), case == "same", "{case}: {result:?}");
        if case == "same" {
            let binding: (i64, i64) = store
                .db
                .query_row(
                    "SELECT mapping_revision,provenance FROM profile_mappings",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(binding, (0, 0));
            drop(store);
            Store::open(&mut control, &f.path).unwrap();
        } else {
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn reset_after_completion_preserves_receipt_and_replay_identity_even_when_latch_write_fails() {
    for failure in [None, Some(Failure::Row), Some(Failure::Commit)] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let private = prepared(&mut store);
        let result = store
            .complete_pairing(store.token(), operation(), &private)
            .unwrap();
        let token: Vec<u8> = store
            .db
            .query_row("SELECT enrollment_token FROM sync_state", [], |r| r.get(0))
            .unwrap();
        let draft = store
            .inspect_bootstrap(store.token(), super::registration_tests::bootstrap())
            .unwrap()
            .unwrap()
            .draft;
        let (proof, ark) = super::registration_tests::authorize(&mut store, &draft, &private);
        let domain = OperationId::from_bytes([21; 16]);
        let body = phi_core::keys::profiles::seal(
            &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
            "phi",
            None,
            &ark,
        )
        .unwrap();
        let a = store.issue_key_read(store.token(), domain, &proof).unwrap();
        store
            .finish_key_read(a, key_effects::ReadResult::Envelope(&body), &private)
            .unwrap();
        let h = store
            .start_pairing_preview(store.token(), domain, &proof, 3)
            .unwrap();
        let a = store
            .issue_pairing_profile_list(store.token(), &h, 3)
            .unwrap();
        store
            .finish_pairing_profile_list(
                a,
                pairing_preview::HttpResponse {
                    status: 200,
                    body: b"[]",
                },
                3,
            )
            .unwrap();
        let a = store.issue_pairing_page(store.token(), &h, 3).unwrap();
        let before = f.scan();
        store.failure = failure;
        assert!(
            store
                .finish_pairing_page(
                    a,
                    pairing_preview::HttpResponse {
                        status: 200,
                        body: &[0x20, 2]
                    },
                    &private,
                    3
                )
                .is_err()
        );
        if failure == Some(Failure::Row) {
            assert_eq!(f.scan(), before);
            store.failure = None;
            store
                .persist_pairing_reconfiguration(store.token())
                .unwrap();
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let state:(Vec<u8>,bool,bool,bool)=store.db.query_row("SELECT enrollment_token,reconfiguration_required,replay_in_progress,full_replay_complete FROM sync_state",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
        assert_eq!(state, (token, true, true, false));
        assert_eq!(
            store
                .complete_pairing(store.token(), operation(), &private)
                .unwrap(),
            result
        );
    }
}

#[test]
fn invalid_completed_parent_receipt_replay_or_mapping_refuses_mount_without_repair() {
    for sql in [
        "DELETE FROM command_receipts",
        "DELETE FROM sync_state",
        "UPDATE sync_state SET enrollment_token=X'00'",
        "UPDATE sync_state SET enrollment_epoch=77",
        "UPDATE sync_state SET full_replay_complete=1",
        "UPDATE sync_state SET marker=X'01'",
        "UPDATE sync_state SET replay_in_progress=0",
        "UPDATE sync_state SET replay_generation=2",
        "UPDATE lifecycle_journals SET outcome=NULL WHERE kind=7",
        "UPDATE lifecycle_journals SET format_version=2 WHERE kind=7",
        "UPDATE command_receipts SET command_digest=zeroblob(32)",
        "UPDATE command_receipts SET result=X'01010000000000000001'",
        "DELETE FROM profile_mappings",
        "UPDATE profile_mappings SET provenance=99",
        "UPDATE profile_mappings SET provenance=2",
        "UPDATE profile_mappings SET mapping_revision=9999",
        "UPDATE profile_mappings SET global_uuid=CAST('other' AS BLOB)",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let private = prepared(&mut store);
        store
            .complete_pairing(store.token(), operation(), &private)
            .unwrap();
        store.db.execute_batch(sql).unwrap();
        drop(store);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn pairing_completion_is_atomic_and_a_restart_retry_only_recovers_its_receipt() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let private = prepared(&mut store);
    let before = header(&store.db).unwrap();
    let outcome = store
        .complete_pairing(store.token(), operation(), &private)
        .unwrap();
    assert_eq!(
        outcome,
        Outcome::Changed(StoreRevision::new(before.0 + 1).unwrap())
    );
    assert_eq!(header(&store.db).unwrap(), (before.0 + 1, before.1 + 1));
    let mapped: Vec<u8> = store
        .db
        .query_row(
            "SELECT global_uuid FROM profile_mappings WHERE local_id='Default'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(mapped, b"account-default");
    let state: (Option<Vec<u8>>, bool, bool) = store
        .db
        .query_row(
            "SELECT marker,replay_in_progress,full_replay_complete FROM sync_state",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(state, (None, true, false));
    assert_eq!(
        store.receipt(store.token(), operation()).unwrap(),
        Some(outcome.clone())
    );
    let snapshot = f.scan();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .complete_pairing(store.token(), operation(), &private)
            .unwrap(),
        outcome
    );
    assert_eq!(f.scan(), snapshot);
    assert!(
        store
            .complete_pairing(store.token(), OperationId::from_bytes([230; 16]), &private)
            .is_err()
    );
    assert_eq!(f.scan(), snapshot);
}

#[test]
fn pairing_existing_space_confirmation_retires_pre_review_content_priority_without_landing_preview()
{
    use phi_core::{
        commands::EditSpace,
        wire::{EntityKind, PhiEntity, SettingValue, SpaceEntity},
    };
    for add_as_new in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        add_space(&store);
        let edit = Request {
            operation: OperationId::from_bytes([211; 16]),
            store: store.token().store,
            expected_revision: None,
            command: Command::EditSpace(EditSpace {
                id: LocalSpaceId::new("work".into()).unwrap(),
                name: Some("Offline before review".into()),
                color_hex: None,
                icon_name: None,
            }),
        };
        store.execute_at(store.token(), &edit, date()).unwrap();
        let private = prepared_existing_space(&mut store, add_as_new);
        store
            .complete_pairing(store.token(), operation(), &private)
            .unwrap();
        assert_eq!(
            store
                .db
                .query_row("SELECT name FROM spaces WHERE local_id='work'", [], |r| {
                    r.get::<_, String>(0)
                })
                .unwrap(),
            "Offline before review"
        );
        let remote = PhiEntity {
            kind: Some(EntityKind::Space(SpaceEntity {
                space_uuid: "s1".into(),
                name: Some(SettingValue::string("First account replay", 1)),
                ..Default::default()
            })),
            ..Default::default()
        };
        let projected =
            crate::data::space_content::project(&store.db, "work", &remote, true).unwrap();
        let Some(EntityKind::Space(s)) = projected.kind else {
            panic!()
        };
        assert_eq!(
            wire::value(&s.name).str(),
            if add_as_new {
                "Offline before review"
            } else {
                "First account replay"
            }
        );
    }
}

#[path = "data_pairing_space_handoff_tests.rs"]
mod space_handoff;
