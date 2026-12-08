use super::pairing_preview_tests::setup;
use super::pairing_review_tests::{complete_preview, inventory};
use super::*;
use phi_core::keys::{DevicePrivateKey, SymmetricKey};

fn operation() -> OperationId {
    OperationId::from_bytes([71; 16])
}
pub(super) fn confirmed(
    store: &mut Store<'_, '_>,
    proof: &registration::DeviceAuthorization,
    private: &DevicePrivateKey,
    ark: &SymmetricKey,
    now: u64,
) -> pairing_review::Confirmation {
    let preview = complete_preview(store, proof, private, ark, now);
    let a = store
        .issue_pairing_review(store.token(), &preview, now)
        .unwrap();
    let review = store.finish_pairing_review(a, inventory(), now).unwrap();
    let choice = store
        .choose_pairing(store.token(), &review, Default::default(), now)
        .unwrap();
    let preview = complete_preview(store, proof, private, ark, now + 1);
    let a = store
        .issue_pairing_confirmation(store.token(), &choice, &preview, now + 1)
        .unwrap();
    store
        .finish_pairing_confirmation(a, inventory(), now + 1)
        .unwrap()
}

#[test]
fn pairing_staging_consumes_consent_and_persists_only_intent() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, draft, proof, ark) = setup(&mut store);
    let c = confirmed(&mut store, &proof, &private, &ark, 0);
    let before = header(&store.db).unwrap();
    // A confirmation alone leaves no intent to find.
    assert_eq!(store.current_pairing(store.token()).unwrap(), None);
    let plan = store
        .stage_pairing(store.token(), operation(), &c, 2)
        .unwrap();
    assert_eq!(header(&store.db).unwrap(), (before.0 + 1, before.1 + 1));
    // The staged intent is found without its operation ID.
    assert_eq!(
        store.current_pairing(store.token()).unwrap(),
        Some(plan.clone())
    );
    assert_eq!(plan.phase, pairing::Phase::Prepared);
    assert_eq!(plan.profiles.len(), 1);
    assert!(
        store
            .validate_pairing_confirmation(store.token(), &c, 2)
            .is_err()
    );
    assert!(
        store
            .stage_pairing(store.token(), operation(), &c, 2)
            .is_err()
    );
    for table in [
        "profile_mappings",
        "space_mappings",
        "host_effects",
        "sync_state",
        "command_receipts",
    ] {
        assert_eq!(
            store
                .db
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0,
            "{table}"
        );
    }
    let c = confirmed(&mut store, &proof, &private, &ark, 3);
    let before = f.scan();
    assert_eq!(
        store
            .stage_pairing(store.token(), operation(), &c, 5)
            .unwrap(),
        plan
    );
    assert_eq!(f.scan(), before);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.inspect_pairing(store.token(), operation()).unwrap(),
        Some(plan.clone())
    );
    assert!(
        store
            .validate_pairing_confirmation(store.token(), &c, 6)
            .is_err()
    );
    assert!(
        store
            .start_pairing_preview(store.token(), OperationId::from_bytes([21; 16]), &proof, 7)
            .is_err()
    );
    let (proof, ark) = super::registration_tests::authorize(&mut store, &draft, &private);
    let body = phi_core::keys::profiles::seal(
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
        .finish_key_read(a, key_effects::ReadResult::Envelope(&body), &private)
        .unwrap();
    let c = confirmed(&mut store, &proof, &private, &ark, 8);
    let before = f.scan();
    assert_eq!(
        store
            .stage_pairing(store.token(), operation(), &c, 10)
            .unwrap(),
        plan
    );
    assert_eq!(f.scan(), before);
}

#[test]
fn pairing_stage_faults_rollback_or_recover_the_original_journal() {
    for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let c = confirmed(&mut store, &proof, &private, &ark, 0);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store
                .stage_pairing(store.token(), operation(), &c, 2)
                .is_err()
        );
        store.failure = None;
        assert!(
            store
                .validate_pairing_confirmation(store.token(), &c, 2)
                .is_err()
        );
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before);
            let c = confirmed(&mut store, &proof, &private, &ark, 3);
            store
                .stage_pairing(store.token(), operation(), &c, 5)
                .unwrap();
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let op = store
            .inspect_pairing(store.token(), operation())
            .unwrap()
            .unwrap();
        assert_eq!(op.phase, pairing::Phase::Prepared);
        assert_eq!(op.profiles.len(), 1);
    }
}

#[test]
fn pairing_stage_rejects_changes_and_operation_aliases_before_writing() {
    for scenario in [
        "local",
        "expired",
        "domain",
        "receipt",
        "lifecycle",
        "other_pairing",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        if scenario == "other_pairing" {
            let c = confirmed(&mut store, &proof, &private, &ark, 0);
            store
                .stage_pairing(store.token(), OperationId::from_bytes([72; 16]), &c, 2)
                .unwrap();
        }
        let c = confirmed(&mut store, &proof, &private, &ark, 3);
        let mut id = operation();
        match scenario {
            "local" => {
                store
                    .db
                    .execute("UPDATE profiles SET guid='changed'", [])
                    .unwrap();
            }
            "domain" => {
                store
                    .cancel_key_operation(store.token(), OperationId::from_bytes([21; 16]))
                    .unwrap();
            }
            "receipt" => {
                let request = request(20, "changed");
                id = request.operation;
                store.execute(store.token(), &request).unwrap();
            }
            "lifecycle" => id = OperationId::from_bytes([21; 16]),
            _ => {}
        }
        let before = f.scan();
        let now = if scenario == "expired" { 120_004 } else { 5 };
        assert!(
            store.stage_pairing(store.token(), id, &c, now).is_err(),
            "{scenario}"
        );
        assert_eq!(f.scan(), before);
        assert!(
            store
                .validate_pairing_confirmation(store.token(), &c, 5)
                .is_err(),
            "{scenario}"
        );
    }
}

#[test]
fn original_pairing_intent_cannot_be_rebound_to_new_review_evidence() {
    for sql in [
        "UPDATE profiles SET guid='other'",
        "INSERT INTO space_preferences VALUES('default-space','unknown','value',NULL)",
        "INSERT INTO profile_mappings VALUES('Default',CAST('other' AS BLOB),0,0)",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let c = confirmed(&mut store, &proof, &private, &ark, 0);
        let original = store
            .stage_pairing(store.token(), operation(), &c, 2)
            .unwrap();
        store.db.execute(sql, []).unwrap();
        let c = confirmed(&mut store, &proof, &private, &ark, 3);
        let before = f.scan();
        assert!(matches!(
            store.stage_pairing(store.token(), operation(), &c, 5),
            Err(Error::OperationIdConflict)
        ));
        assert_eq!(f.scan(), before);
        assert_eq!(
            store.inspect_pairing(store.token(), operation()).unwrap(),
            Some(original)
        );
    }
}

#[test]
fn cancelling_retained_pairing_is_atomic_and_does_not_restore_consent() {
    for failure in [
        None,
        Some(Failure::Row),
        Some(Failure::Sequence),
        Some(Failure::Commit),
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let c = confirmed(&mut store, &proof, &private, &ark, 0);
        store
            .stage_pairing(store.token(), operation(), &c, 2)
            .unwrap();
        let c = confirmed(&mut store, &proof, &private, &ark, 3);
        let before = f.scan();
        store.failure = failure;
        let result = store.cancel_pairing(store.token(), operation());
        assert_eq!(result.is_err(), failure.is_some());
        store.failure = None;
        assert!(
            store
                .validate_pairing_confirmation(store.token(), &c, 5)
                .is_err()
        );
        if matches!(failure, Some(Failure::Row | Failure::Sequence)) {
            assert_eq!(f.scan(), before);
            store.cancel_pairing(store.token(), operation()).unwrap();
        }
        if failure != Some(Failure::Commit) {
            // A cancelled intent is none to continue, and the one that
            // replaces it is.
            assert_eq!(store.current_pairing(store.token()).unwrap(), None);
            let c = confirmed(&mut store, &proof, &private, &ark, 6);
            assert!(
                store
                    .stage_pairing(store.token(), operation(), &c, 8)
                    .is_err()
            );
            let c = confirmed(&mut store, &proof, &private, &ark, 9);
            let replacement = store
                .stage_pairing(store.token(), OperationId::from_bytes([72; 16]), &c, 11)
                .unwrap();
            assert_eq!(
                store.current_pairing(store.token()).unwrap(),
                Some(replacement)
            );
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        // A new mount finds the same intent, and the reading writes nothing.
        let before = f.scan();
        assert_eq!(
            store
                .current_pairing(store.token())
                .unwrap()
                .map(|found| found.operation),
            (failure != Some(Failure::Commit)).then(|| OperationId::from_bytes([72; 16]))
        );
        assert_eq!(f.scan(), before);
        assert_eq!(
            store
                .inspect_pairing(store.token(), operation())
                .unwrap()
                .unwrap()
                .phase,
            pairing::Phase::Cancelled
        );
    }
}

#[test]
fn journal_header_and_evidence_corruption_refuse_reopen_without_writes() {
    for sql in [
        "UPDATE lifecycle_journals SET format_version=2 WHERE kind=7",
        "UPDATE lifecycle_journals SET stage=3 WHERE kind=7",
        "UPDATE lifecycle_journals SET outcome=1 WHERE kind=7",
        "UPDATE lifecycle_journals SET request_id='unexpected' WHERE kind=7",
        "UPDATE lifecycle_journals SET target_identity=X'01' WHERE kind=7",
        "UPDATE lifecycle_journals SET expected_revision=0 WHERE kind=7",
        "UPDATE lifecycle_journals SET public_key_identity=X'01' WHERE kind=7",
        "UPDATE lifecycle_journals SET secret_reference='unexpected' WHERE kind=7",
        "UPDATE lifecycle_journals SET attempt_count=1 WHERE kind=7",
        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=7",
        "UPDATE lifecycle_journals SET evidence=X'01' WHERE kind=7",
        "UPDATE lifecycle_journals SET evidence=CAST(evidence || X'01' AS BLOB) WHERE kind=7",
        "UPDATE lifecycle_journals SET enrollment_epoch=2 WHERE kind=7",
        "UPDATE lifecycle_journals SET security_generation=1 WHERE kind=7",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let c = confirmed(&mut store, &proof, &private, &ark, 0);
        store
            .stage_pairing(store.token(), operation(), &c, 2)
            .unwrap();
        drop(store);
        f.connection().execute(sql, []).unwrap();
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(f.scan(), before, "{sql}");
    }
}

#[test]
fn a_valid_checksum_cannot_admit_malformed_counts_strings_or_duplicate_decisions() {
    for change in ["count", "length", "utf8", "duplicate", "tag", "trailing"] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let c = confirmed(&mut store, &proof, &private, &ark, 0);
        store
            .stage_pairing(store.token(), operation(), &c, 2)
            .unwrap();
        let (mut evidence, epoch, security): (Vec<u8>, i64, i64) = store.db.query_row(
            "SELECT evidence,enrollment_epoch,security_generation FROM lifecycle_journals WHERE kind=7", [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
        drop(store);
        // Independently specified v1 layout: magic, two UUIDs, review digest,
        // Profile count, then tag and two length-prefixed UTF-8 strings.
        let count = b"phi-pairing-operation-v1\0".len() + 16 + 16 + 32;
        let first = count + 8;
        match change {
            "count" => evidence[count..first].copy_from_slice(&u64::MAX.to_be_bytes()),
            "length" => evidence[first + 1..first + 9].copy_from_slice(&u64::MAX.to_be_bytes()),
            "utf8" => evidence[first + 9] = 0xff,
            "tag" => evidence[first] = 9,
            "trailing" => evidence.push(1),
            "duplicate" => {
                let record = evidence[first..first + 1 + 8 + 7 + 8 + 2].to_vec();
                evidence.splice(first..first, record);
                evidence[count..first].copy_from_slice(&2u64.to_be_bytes());
            }
            _ => unreachable!(),
        }
        let mut h = Sha256::new();
        h.update(b"phi-pairing-journal-v1\0");
        h.update([2; 16]);
        h.update(operation().as_bytes());
        for n in [epoch, security, 1] {
            h.update(n.to_be_bytes());
        }
        h.update(&evidence);
        let digest: [u8; 32] = h.finalize().into();
        f.connection()
            .execute(
                "UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=7",
                params![evidence, digest.as_slice()],
            )
            .unwrap();
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{change}");
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn admission_read_failures_retire_consent_but_a_foreign_token_does_not() {
    for scenario in ["data", "control", "foreign"] {
        let f = Fixture::new();
        let foreign = Fixture::new_named("foreign");
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut other_lock = locking::AccountLock::acquire(&foreign.dir).unwrap();
        let mut other_control = ControlStore::open(&mut other_lock, &foreign.identity).unwrap();
        let other = Store::open(&mut other_control, &foreign.path).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let c = confirmed(&mut store, &proof, &private, &ark, 0);
        let before = f.scan();
        let db = Connection::open(f.dir.join("control.sqlite")).unwrap();
        if scenario == "data" {
            store.db.execute_batch("BEGIN").unwrap();
        }
        if scenario == "control" {
            db.execute_batch("ALTER TABLE control_meta RENAME TO unavailable_control")
                .unwrap();
        }
        let token = if scenario == "foreign" {
            other.token()
        } else {
            store.token()
        };
        assert!(store.stage_pairing(token, operation(), &c, 2).is_err());
        if scenario == "data" {
            store.db.execute_batch("ROLLBACK").unwrap();
        }
        if scenario == "control" {
            db.execute_batch("ALTER TABLE unavailable_control RENAME TO control_meta")
                .unwrap();
        }
        assert_eq!(
            store
                .validate_pairing_confirmation(store.token(), &c, 2)
                .is_ok(),
            scenario == "foreign"
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn an_occupied_child_id_refuses_staging_without_minting_another_identity() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, proof, ark) = setup(&mut store);
    let mut request = request(20, "changed");
    request.operation =
        phi_core::ids::generate_pairing_key_operation(StoreId::from_bytes([2; 16]), operation(), 0);
    request.expected_revision = None;
    store.execute(store.token(), &request).unwrap();
    let c = confirmed(&mut store, &proof, &private, &ark, 0);
    let before = f.scan();
    assert!(matches!(
        store.stage_pairing(store.token(), operation(), &c, 2),
        Err(Error::OperationIdConflict)
    ));
    assert_eq!(f.scan(), before);
    assert!(
        store
            .inspect_pairing(store.token(), operation())
            .unwrap()
            .is_none()
    );
}

#[test]
fn all_profile_and_space_decisions_keep_exact_names_order_and_child_identities_on_reopen() {
    use base64::Engine;
    use pairing_preview::HttpResponse;
    use pairing_review::{Choices, InventoryResult, NativeProfile};
    use phi_core::{
        ids::{ProfileUuid, SpaceUuid},
        pairing::{profiles, spaces},
    };
    fn native() -> InventoryResult {
        InventoryResult::Observed(vec![
            NativeProfile {
                id: LocalProfileId::new("Default".into()).unwrap(),
                name: "Local".into(),
                device_only: false,
            },
            NativeProfile {
                id: LocalProfileId::new("work".into()).unwrap(),
                name: "e\u{301}\0New".into(),
                device_only: false,
            },
        ])
    }
    fn preview(
        store: &mut Store<'_, '_>,
        proof: &registration::DeviceAuthorization,
        private: &DevicePrivateKey,
        ark: &SymmetricKey,
        now: u64,
    ) -> pairing_preview::Handle {
        let h = store
            .start_pairing_preview(store.token(), OperationId::from_bytes([21; 16]), proof, now)
            .unwrap();
        let a = store
            .issue_pairing_profile_list(store.token(), &h, now)
            .unwrap();
        store
            .finish_pairing_profile_list(
                a,
                HttpResponse {
                    status: 200,
                    body: br#"[{"profile_uuid":"p1"},{"profile_uuid":"p2"}]"#,
                },
                now,
            )
            .unwrap();
        for (i, (id, name, default)) in [("p1", "Profile", true), ("p2", "é\0Remote", false)]
            .into_iter()
            .enumerate()
        {
            let encrypted = phi_core::keys::profiles::seal(
                &SymmetricKey::from_bytes(&[44; 32]).unwrap(),
                name,
                Some(default),
                ark,
            )
            .unwrap();
            let body = serde_json::to_vec(&serde_json::json!({"profile_uuid":id,"profile_key_envelope":base64::engine::general_purpose::STANDARD.encode(encrypted)})).unwrap();
            let a = store
                .issue_pairing_profile_key(store.token(), &h, i, now)
                .unwrap();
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
        let a = store.issue_pairing_page(store.token(), &h, now).unwrap();
        store
            .finish_pairing_page(
                a,
                HttpResponse {
                    status: 200,
                    body: &super::pairing_preview_tests::page(),
                },
                private,
                now,
            )
            .unwrap();
        h
    }
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, proof, ark) = setup(&mut store);
    store
        .db
        .execute(
            "INSERT INTO profiles VALUES('work','work-guid',?,NULL,NULL,0,0,0)",
            ["e\u{301}\0New"],
        )
        .unwrap();
    for (id, order) in [("space-a", 0), ("space-b", 1)] {
        let date = TimestampValue(LocalTimestamp::from_unix_milliseconds(10));
        store
            .db
            .execute(
                "INSERT INTO spaces VALUES(?,'work','Work','#fff','work',9,?,?,?,0,0)",
                params![id, order, date, date],
            )
            .unwrap();
    }
    let scan = preview(&mut store, &proof, &private, &ark, 0);
    let a = store.issue_pairing_review(store.token(), &scan, 0).unwrap();
    let review = store.finish_pairing_review(a, native(), 0).unwrap();
    let mut choices = Choices::default();
    choices.remotes.insert(
        ProfileUuid::new("p2".into()).unwrap(),
        profiles::RemoteChoice::CreateLocal,
    );
    choices.spaces.insert(
        SpaceRef::Space(LocalSpaceId::new("space-a".into()).unwrap()),
        spaces::Assignment::Existing(SpaceUuid::new("s1".into()).unwrap()),
    );
    choices.spaces.insert(
        SpaceRef::Space(LocalSpaceId::new("space-b".into()).unwrap()),
        spaces::Assignment::AddAsNew,
    );
    let chosen = store
        .choose_pairing(store.token(), &review, choices, 0)
        .unwrap();
    let scan = preview(&mut store, &proof, &private, &ark, 1);
    let a = store
        .issue_pairing_confirmation(store.token(), &chosen, &scan, 1)
        .unwrap();
    let c = store.finish_pairing_confirmation(a, native(), 1).unwrap();
    let plan = store
        .stage_pairing(store.token(), operation(), &c, 2)
        .unwrap();
    assert_eq!(
        plan.profiles,
        vec![
            profiles::Decision::Adopt {
                local: LocalProfileId::new("Default".into()).unwrap(),
                remote: ProfileUuid::new("p1".into()).unwrap()
            },
            profiles::Decision::RegisterNew {
                local: LocalProfileId::new("work".into()).unwrap(),
                name: "e\u{301}\0New".into()
            },
            profiles::Decision::CreateLocal {
                remote: ProfileUuid::new("p2".into()).unwrap(),
                name: "é\0Remote".into()
            },
        ]
    );
    assert_eq!(plan.spaces.len(), 2);
    assert_eq!(plan.profile_step(0).unwrap().remote.as_str(), "p1");
    assert_eq!(
        plan.profile_step(1).unwrap().key_operation.to_lowercase(),
        "5ad40ad2-97fd-8b0a-bd4c-46162b962429"
    );
    assert!(plan.profile_step(1).unwrap().native_effect.is_none());
    assert!(plan.profile_step(2).unwrap().native_effect.is_some());
    assert_eq!(plan.space_target(0).unwrap().as_str(), "s1");
    assert_ne!(plan.space_target(1).unwrap().as_str(), "s1");
    assert!(plan.profile_step(3).is_none());
    assert!(plan.space_target(2).is_none());
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.inspect_pairing(store.token(), operation()).unwrap(),
        Some(plan)
    );
}
