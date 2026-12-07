use super::registration_tests::{authorize, bootstrap, prepare_with_key};
use super::*;
use crate::data::{
    key_effects::{Intent, ReadResult},
    pairing_preview::HttpResponse,
    registration::DeviceAuthorization,
};
use base64::Engine;
use phi_core::keys::{DevicePrivateKey, SymmetricKey, bootstrap::Draft, profiles};
fn domain() -> OperationId {
    OperationId::from_bytes([21; 16])
}
pub(super) fn setup(
    store: &mut Store<'_, '_>,
) -> (DevicePrivateKey, Draft, DeviceAuthorization, SymmetricKey) {
    setup_with_key(store, DevicePrivateKey::from_bytes(&[101; 32]).unwrap())
}
pub(super) fn setup_with_key(
    store: &mut Store<'_, '_>,
    private: DevicePrivateKey,
) -> (DevicePrivateKey, Draft, DeviceAuthorization, SymmetricKey) {
    let (private, draft, code) = prepare_with_key(store, private);
    store
        .confirm_bootstrap_recovery(store.token(), bootstrap(), code.expose(), &private)
        .unwrap();
    let (proof, ark) = authorize(store, &draft, &private);
    store
        .stage_key_operation(
            store.token(),
            domain(),
            &proof,
            &Intent::PhiDomain,
            &private,
        )
        .unwrap();
    refresh_domain(store, &proof, &private, &ark);
    (private, draft, proof, ark)
}
fn refresh_domain(
    store: &mut Store<'_, '_>,
    proof: &DeviceAuthorization,
    private: &DevicePrivateKey,
    ark: &SymmetricKey,
) {
    let envelope = profiles::seal(
        &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
        "phi",
        None,
        ark,
    )
    .unwrap();
    let read = store
        .issue_key_read(store.token(), domain(), proof)
        .unwrap();
    store
        .finish_key_read(read, ReadResult::Envelope(&envelope), private)
        .unwrap();
}
pub(super) fn page() -> Vec<u8> {
    page_at(1, 0)
}
fn page_at(case: usize, index: usize) -> Vec<u8> {
    let f: serde_json::Value =
        serde_json::from_str(include_str!("../../../compatibility/pairing-preview.json")).unwrap();
    let s = f["cases"][case]["responses"][index].as_str().unwrap();
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
fn list(store: &mut Store<'_, '_>, id: &pairing_preview::Handle, body: &[u8]) {
    let attempt = store
        .issue_pairing_profile_list(store.token(), id, 0)
        .unwrap();
    assert_eq!(attempt.path(), "/keys/v1/profiles");
    store
        .finish_pairing_profile_list(attempt, HttpResponse { status: 200, body }, 0)
        .unwrap();
}
pub(super) fn envelope(id: &str, name: &str, ark: &SymmetricKey) -> Vec<u8> {
    let cipher = profiles::seal(
        &SymmetricKey::from_bytes(&[44; 32]).unwrap(),
        name,
        Some(true),
        ark,
    )
    .unwrap();
    json_envelope(id, &cipher)
}
fn json_envelope(id: &str, cipher: &[u8]) -> Vec<u8> {
    let text = base64::engine::general_purpose::STANDARD.encode(cipher);
    serde_json::to_vec(&serde_json::json!({"profile_uuid":id,"profile_key_envelope":text})).unwrap()
}
#[test]
fn owner_preview_keeps_enumeration_order_and_writes_no_account_data() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, proof, ark) = setup(&mut store);
    let before = f.scan();
    let id = store
        .start_pairing_preview(store.token(), domain(), &proof, 0)
        .unwrap();
    list(
        &mut store,
        &id,
        br#"[{"profile_uuid":"p2"},{"profile_uuid":"p1"}]"#,
    );
    let a = store
        .issue_pairing_profile_key(store.token(), &id, 0, 0)
        .unwrap();
    let b = store
        .issue_pairing_profile_key(store.token(), &id, 1, 0)
        .unwrap();
    assert!(store.issue_pairing_page(store.token(), &id, 0).is_err());
    store
        .finish_pairing_profile_key(
            b,
            HttpResponse {
                status: 200,
                body: &envelope("p1", "Old name", &ark),
            },
            &private,
            0,
        )
        .unwrap();
    store
        .finish_pairing_profile_key(
            a,
            HttpResponse {
                status: 404,
                body: b"",
            },
            &private,
            0,
        )
        .unwrap();
    let get = store.issue_pairing_page(store.token(), &id, 0).unwrap();
    assert_eq!(get.device_id(), private.public_key().unwrap().id());
    assert!(
        store
            .finish_pairing_page(
                get,
                HttpResponse {
                    status: 200,
                    body: &page()
                },
                &private,
                0
            )
            .unwrap()
    );
    let view = store.pairing_preview(store.token(), &id).unwrap();
    assert_eq!(
        view.profiles()
            .iter()
            .map(|r| r.id.as_str())
            .collect::<Vec<_>>(),
        vec!["p2", "p1"]
    );
    assert!(view.profiles()[0].name.is_none());
    assert_eq!(view.profiles()[1].name.as_deref(), Some("Profile"));
    assert_eq!(view.profiles()[1].is_default, Some(true));
    assert_eq!(view.spaces().spaces().len(), 1);
    assert_eq!(view.unreadable_profiles(), 1);
    assert_eq!(f.scan(), before);
}
#[test]
fn failed_auth_refresh_or_domain_refresh_invalidates_old_preview_even_after_rollback() {
    for change in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, _) = setup(&mut store);
        let id = store
            .start_pairing_preview(store.token(), domain(), &proof, 0)
            .unwrap();
        let attempt = store
            .issue_pairing_profile_list(store.token(), &id, 0)
            .unwrap();
        store.failure = Some(Failure::Row);
        match change {
            0 => {
                assert!(
                    store
                        .issue_device_status(store.token(), OperationId::from_bytes([191; 16]))
                        .is_err()
                );
            }
            1 => {
                assert!(
                    store
                        .issue_key_read(store.token(), domain(), &proof)
                        .is_err()
                );
            }
            _ => {
                assert!(store.cancel_key_operation(store.token(), domain()).is_err());
            }
        }
        store.failure = None;
        assert!(
            store
                .finish_pairing_profile_list(
                    attempt,
                    HttpResponse {
                        status: 200,
                        body: b"[]"
                    },
                    0
                )
                .is_err()
        );
        assert!(store.pairing_preview(store.token(), &id).is_err());
        assert!(
            store
                .issue_pairing_profile_list(store.token(), &id, 0)
                .is_err()
        );
        let _ = private;
    }
}

#[test]
fn server_reset_is_durable_and_failed_latch_writes_cannot_restart_preview() {
    for failure in [
        None,
        Some(Failure::Row),
        Some(Failure::Sequence),
        Some(Failure::Commit),
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let (private, draft, ark);
        {
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let setup_result = setup(&mut store);
            private = setup_result.0;
            draft = setup_result.1;
            let proof = setup_result.2;
            ark = setup_result.3;
            let id = store
                .start_pairing_preview(store.token(), domain(), &proof, 0)
                .unwrap();
            list(&mut store, &id, b"[]");
            let attempt = store.issue_pairing_page(store.token(), &id, 0).unwrap();
            let before = f.scan();
            store.failure = failure;
            let result = store.finish_pairing_page(
                attempt,
                HttpResponse {
                    status: 200,
                    body: &[0x20, 2],
                },
                &private,
                0,
            );
            if failure.is_none() {
                assert!(matches!(
                    result,
                    Err(Error::PairingPreview(
                        phi_core::pairing::preview::Error::ReconfigurationRequired
                    ))
                ));
            } else {
                assert!(matches!(
                    result,
                    Err(Error::Storage(_) | Error::CommitOutcomeUnknown)
                ));
            }
            assert!(
                store
                    .start_pairing_preview(store.token(), domain(), &proof, 0)
                    .is_err()
            );
            store.failure = None;
            if matches!(failure, Some(Failure::Row | Failure::Sequence)) {
                assert_eq!(f.scan(), before);
                store
                    .persist_pairing_reconfiguration(store.token())
                    .unwrap();
            }
            if failure != Some(Failure::Commit) {
                let persisted = f.scan();
                store
                    .persist_pairing_reconfiguration(store.token())
                    .unwrap();
                assert_eq!(f.scan(), persisted);
            }
        }
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (proof, _) = authorize(&mut store, &draft, &private);
        refresh_domain(&mut store, &proof, &private, &ark);
        assert!(matches!(
            store.start_pairing_preview(store.token(), domain(), &proof, 0),
            Err(Error::RecoveryRequired)
        ));
        // The fresh latch row passed no entity: it starts at this build's
        // inbound acceptance version (M5 W8).
        let row: (i64, bool, bool, bool, i64) = store
            .db
            .query_row(
                "SELECT reconfiguration_required,marker IS NULL,birthday IS NULL,enrollment_token IS NULL,inbound_acceptance_version FROM sync_state",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap();
        assert_eq!(
            row,
            (
                1,
                true,
                true,
                true,
                i64::from(phi_core::sync::INBOUND_ACCEPTANCE_VERSION)
            )
        );
    }
}

#[test]
fn cancellation_refresh_and_remount_do_not_reuse_inflight_or_completed_evidence() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let (old_handle, old_attempt, old_token, private, draft, ark);
    {
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let values = setup(&mut store);
        private = values.0;
        draft = values.1;
        let proof = values.2;
        ark = values.3;
        old_token = store.token();
        old_handle = store
            .start_pairing_preview(store.token(), domain(), &proof, 0)
            .unwrap();
        let cancelled = store
            .issue_pairing_profile_list(store.token(), &old_handle, 0)
            .unwrap();
        store
            .cancel_pairing_preview(store.token(), &old_handle)
            .unwrap();
        assert!(
            store
                .finish_pairing_profile_list(
                    cancelled,
                    HttpResponse {
                        status: 200,
                        body: b"[]"
                    },
                    0
                )
                .is_err()
        );
        let completed = store
            .start_pairing_preview(store.token(), domain(), &proof, 0)
            .unwrap();
        list(&mut store, &completed, b"[]");
        let get = store
            .issue_pairing_page(store.token(), &completed, 0)
            .unwrap();
        store
            .finish_pairing_page(
                get,
                HttpResponse {
                    status: 200,
                    body: &page(),
                },
                &private,
                0,
            )
            .unwrap();
        assert!(store.pairing_preview(store.token(), &completed).is_ok());
        refresh_domain(&mut store, &proof, &private, &ark);
        assert!(store.pairing_preview(store.token(), &completed).is_err());
        let pending = store
            .start_pairing_preview(store.token(), domain(), &proof, 0)
            .unwrap();
        old_attempt = store
            .issue_pairing_profile_list(store.token(), &pending, 0)
            .unwrap();
    }
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .finish_pairing_profile_list(
                old_attempt,
                HttpResponse {
                    status: 401,
                    body: b""
                },
                0
            )
            .is_err()
    );
    assert!(store.pairing_preview(old_token, &old_handle).is_err());
    let (proof, _) = authorize(&mut store, &draft, &private);
    assert!(
        store
            .start_pairing_preview(store.token(), domain(), &proof, 0)
            .is_err()
    );
    refresh_domain(&mut store, &proof, &private, &ark);
    assert!(
        store
            .start_pairing_preview(store.token(), domain(), &proof, 0)
            .is_ok()
    );
}

#[test]
fn callbacks_from_another_account_or_superseded_scan_do_not_retire_current_authority() {
    let a = Fixture::new_named("preview-a");
    let b = Fixture::new_named("preview-b");
    let mut la = locking::AccountLock::acquire(&a.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&b.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &a.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &b.identity).unwrap();
    let mut sa = Store::open(&mut ca, &a.path).unwrap();
    let mut sb = Store::open(&mut cb, &b.path).unwrap();
    let (_, _, pa, _) = setup(&mut sa);
    let (_, _, pb, _) = setup(&mut sb);
    let ha = sa
        .start_pairing_preview(sa.token(), domain(), &pa, 0)
        .unwrap();
    let hb = sb
        .start_pairing_preview(sb.token(), domain(), &pb, 0)
        .unwrap();
    let foreign = sa.issue_pairing_profile_list(sa.token(), &ha, 0).unwrap();
    let own = sb.issue_pairing_profile_list(sb.token(), &hb, 0).unwrap();
    assert!(
        sb.finish_pairing_profile_list(
            foreign,
            HttpResponse {
                status: 401,
                body: b""
            },
            0
        )
        .is_err()
    );
    sb.validate_device_authorization(sb.token(), &pb).unwrap();
    sb.finish_pairing_profile_list(
        own,
        HttpResponse {
            status: 200,
            body: b"[]",
        },
        0,
    )
    .unwrap();
    let stale = sb.issue_pairing_page(sb.token(), &hb, 0).unwrap();
    let latest = sb
        .start_pairing_preview(sb.token(), domain(), &pb, 0)
        .unwrap();
    assert!(
        sb.finish_pairing_page(
            stale,
            HttpResponse {
                status: 401,
                body: b""
            },
            &DevicePrivateKey::from_bytes(&[0; 32]).unwrap(),
            0
        )
        .is_err()
    );
    sb.validate_device_authorization(sb.token(), &pb).unwrap();
    list(&mut sb, &latest, b"[]");
}

#[test]
fn authorization_failure_at_each_http_boundary_retires_every_dependent_key_permit() {
    for boundary in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, _) = setup(&mut store);
        let before = f.scan();
        let id = store
            .start_pairing_preview(store.token(), domain(), &proof, 0)
            .unwrap();
        let unauthorized = HttpResponse {
            status: 403,
            body: b"do not parse this",
        };
        let result = match boundary {
            0 => {
                let get = store
                    .issue_pairing_profile_list(store.token(), &id, 0)
                    .unwrap();
                store.finish_pairing_profile_list(get, unauthorized, 0)
            }
            1 => {
                list(&mut store, &id, br#"[{"profile_uuid":"p1"}]"#);
                let get = store
                    .issue_pairing_profile_key(store.token(), &id, 0, 0)
                    .unwrap();
                store.finish_pairing_profile_key(get, unauthorized, &private, 0)
            }
            _ => {
                list(&mut store, &id, b"[]");
                let get = store.issue_pairing_page(store.token(), &id, 0).unwrap();
                store
                    .finish_pairing_page(get, unauthorized, &private, 0)
                    .map(|_| ())
            }
        };
        assert!(matches!(result, Err(Error::RecoveryRequired)));
        assert!(
            store
                .validate_device_authorization(store.token(), &proof)
                .is_err()
        );
        assert!(
            store
                .open_key_payload(store.token(), domain(), &proof, &private)
                .is_err()
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn bounded_parallel_envelopes_preserve_slots_and_one_failed_response_discards_the_whole_scan() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, proof, _) = setup(&mut store);
    let before = f.scan();
    let id = store
        .start_pairing_preview(store.token(), domain(), &proof, 0)
        .unwrap();
    let body = serde_json::to_vec(
        &(0..17)
            .map(|n| serde_json::json!({"profile_uuid":format!("p{n}")}))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    list(&mut store, &id, &body);
    assert_eq!(
        store.pairing_profile_ids(store.token(), &id).unwrap().len(),
        17
    );
    let mut pending = (0..16)
        .map(|n| {
            store
                .issue_pairing_profile_key(store.token(), &id, n, 0)
                .unwrap()
        })
        .collect::<Vec<_>>();
    assert!(matches!(
        store.issue_pairing_profile_key(store.token(), &id, 16, 0),
        Err(Error::Busy)
    ));
    assert!(matches!(
        store.issue_pairing_profile_key(store.token(), &id, 0, 0),
        Err(Error::Busy)
    ));
    let last = pending.pop().unwrap();
    store
        .finish_pairing_profile_key(
            last,
            HttpResponse {
                status: 404,
                body: b"",
            },
            &private,
            0,
        )
        .unwrap();
    let final_get = store
        .issue_pairing_profile_key(store.token(), &id, 16, 0)
        .unwrap();
    assert!(matches!(
        store.finish_pairing_profile_key(
            final_get,
            HttpResponse {
                status: 503,
                body: b""
            },
            &private,
            0
        ),
        Err(Error::PreviewUnavailable)
    ));
    for late in pending {
        assert!(
            store
                .finish_pairing_profile_key(
                    late,
                    HttpResponse {
                        status: 404,
                        body: b""
                    },
                    &private,
                    0
                )
                .is_err()
        );
    }
    assert!(store.pairing_preview(store.token(), &id).is_err());
    assert_eq!(f.scan(), before);
}

#[test]
fn unreadable_profile_key_is_not_repaired_by_a_domain_name_and_wrong_dto_is_terminal() {
    for wrong_id in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, ark) = setup(&mut store);
        let id = store
            .start_pairing_preview(store.token(), domain(), &proof, 0)
            .unwrap();
        list(&mut store, &id, br#"[{"profile_uuid":"p1"}]"#);
        let get = store
            .issue_pairing_profile_key(store.token(), &id, 0, 0)
            .unwrap();
        let body = if wrong_id {
            envelope("p2", "Wrong target", &ark)
        } else {
            json_envelope("p1", &[1, 2, 3])
        };
        let result = store.finish_pairing_profile_key(
            get,
            HttpResponse {
                status: 200,
                body: &body,
            },
            &private,
            0,
        );
        if wrong_id {
            assert!(matches!(
                result,
                Err(Error::ProfileRegistry(
                    phi_core::pairing::registry::Error::WrongIdentity
                ))
            ));
            assert!(store.issue_pairing_page(store.token(), &id, 0).is_err());
        } else {
            result.unwrap();
            let get = store.issue_pairing_page(store.token(), &id, 0).unwrap();
            store
                .finish_pairing_page(
                    get,
                    HttpResponse {
                        status: 200,
                        body: &page(),
                    },
                    &private,
                    0,
                )
                .unwrap();
            let result = store.pairing_preview(store.token(), &id).unwrap();
            assert!(result.profiles()[0].name.is_none());
            assert_eq!(result.spaces().profile_names()["p1"], "Profile");
        }
    }
}

#[test]
fn whole_preview_deadline_partial_page_and_changed_context_never_expose_results() {
    for mode in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, proof, _) = setup(&mut store);
        let id = store
            .start_pairing_preview(store.token(), domain(), &proof, 0)
            .unwrap();
        let before = f.scan();
        if mode == 0 {
            let get = store
                .issue_pairing_profile_list(store.token(), &id, 0)
                .unwrap();
            assert!(matches!(
                store.finish_pairing_profile_list(
                    get,
                    HttpResponse {
                        status: 200,
                        body: b"[]"
                    },
                    120_000
                ),
                Err(Error::PairingPreview(
                    phi_core::pairing::preview::Error::TimedOut
                ))
            ));
        } else {
            list(&mut store, &id, b"[]");
            let get = store.issue_pairing_page(store.token(), &id, 0).unwrap();
            if mode == 1 {
                assert!(
                    store
                        .finish_pairing_page(
                            get,
                            HttpResponse {
                                status: 200,
                                body: &page()
                            },
                            &private,
                            120_000
                        )
                        .is_err()
                );
            } else if mode == 2 {
                // A callback must not adopt state changed by another lifecycle
                // transition. It observes the actual stored context, not a host bool.
                store
                    .db
                    .execute(
                        "INSERT INTO sync_state VALUES(1,NULL,NULL,1,1,NULL,0,0,0,0,0,NULL,1)",
                        [],
                    )
                    .unwrap();
                assert!(
                    store
                        .finish_pairing_page(
                            get,
                            HttpResponse {
                                status: 200,
                                body: &page()
                            },
                            &private,
                            0
                        )
                        .is_err()
                );
            } else {
                assert!(
                    !store
                        .finish_pairing_page(
                            get,
                            HttpResponse {
                                status: 200,
                                body: &page_at(2, 0)
                            },
                            &private,
                            0
                        )
                        .unwrap()
                );
                assert!(store.pairing_preview(store.token(), &id).is_err());
                let next = store.issue_pairing_page(store.token(), &id, 0).unwrap();
                assert!(
                    store
                        .finish_pairing_page(
                            next,
                            HttpResponse {
                                status: 503,
                                body: b""
                            },
                            &private,
                            0
                        )
                        .is_err()
                );
            }
        }
        assert!(store.pairing_preview(store.token(), &id).is_err());
        if mode != 2 {
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn failed_parent_approval_cancellation_retires_the_composed_preview() {
    use crate::data::{approval, registration};
    use phi_core::keys::{approval::PendingRequest, devices::Device, seal_device};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let root = OperationId::from_bytes([210; 16]);
    let registration = OperationId::from_bytes([211; 16]);
    let private = DevicePrivateKey::from_bytes(&[17; 32]).unwrap();
    let public = private.public_key().unwrap();
    store
        .stage_legacy_approval(store.token(), root, &public, "Synthetic", "mac")
        .unwrap();
    let get = store.issue_approval_list(store.token(), root).unwrap();
    store
        .finish_approval_list(get, approval::ListResult::Pending(&[]))
        .unwrap();
    let post = store.issue_approval_create(store.token(), root).unwrap();
    store
        .finish_approval_create(post, approval::CreateResult::Created("request"))
        .unwrap();
    let grant = seal_device(&[83; 32], &public).unwrap();
    let request = PendingRequest {
        request_id: "request".into(),
        public_key: public.as_bytes().to_vec(),
    };
    let get = store.issue_approval_poll(store.token(), root).unwrap();
    store
        .finish_approval_poll(
            get,
            approval::PollResult::Request {
                request: &request,
                status: approval::RequestStatus::Approved(&grant),
            },
        )
        .unwrap();
    store
        .stage_approval_registration(
            store.token(),
            registration,
            root,
            &private,
            "Synthetic",
            "mac",
        )
        .unwrap();
    let get = store
        .issue_device_status(store.token(), registration)
        .unwrap();
    store
        .finish_device_status(
            get,
            registration::StatusResult::Devices(&[Device {
                id: public.id(),
                public_key: public.as_bytes().to_vec(),
                status: "active".into(),
            }]),
        )
        .unwrap();
    let get = store
        .issue_device_envelope(store.token(), registration)
        .unwrap();
    let (proof, ark) = store
        .finish_device_envelope(
            get,
            registration::EnvelopeResult::Envelope(&grant),
            &private,
        )
        .unwrap()
        .unwrap();
    store
        .stage_key_operation(
            store.token(),
            domain(),
            &proof,
            &Intent::PhiDomain,
            &private,
        )
        .unwrap();
    refresh_domain(&mut store, &proof, &private, &ark);
    let id = store
        .start_pairing_preview(store.token(), domain(), &proof, 0)
        .unwrap();
    let get = store
        .issue_pairing_profile_list(store.token(), &id, 0)
        .unwrap();
    let before = f.scan();
    store.failure = Some(Failure::Row);
    assert!(store.cancel_approval(store.token(), root).is_err());
    store.failure = None;
    assert!(
        store
            .finish_pairing_profile_list(
                get,
                HttpResponse {
                    status: 200,
                    body: b"[]"
                },
                0
            )
            .is_err()
    );
    assert!(store.pairing_preview(store.token(), &id).is_err());
    assert_eq!(f.scan(), before);
}

#[test]
fn reset_row_validation_refuses_forged_epoch_or_unimplemented_paired_state_without_repair() {
    for mutation in [
        "UPDATE sync_state SET enrollment_epoch=999",
        "UPDATE sync_state SET reconfiguration_required=0",
        "UPDATE sync_state SET marker=x'01'",
        "UPDATE sync_state SET enrollment_token=x'01'",
        "UPDATE sync_state SET replay_in_progress=1",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        {
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, _, proof, _) = setup(&mut store);
            let id = store
                .start_pairing_preview(store.token(), domain(), &proof, 0)
                .unwrap();
            list(&mut store, &id, b"[]");
            let get = store.issue_pairing_page(store.token(), &id, 0).unwrap();
            assert!(
                store
                    .finish_pairing_page(
                        get,
                        HttpResponse {
                            status: 200,
                            body: &[0x20, 2]
                        },
                        &private,
                        0
                    )
                    .is_err()
            );
            store.db.execute(mutation, []).unwrap();
        }
        let before = f.scan();
        assert!(matches!(
            Store::open(&mut control, &f.path),
            Err(Error::InvalidData | Error::UnsupportedState)
        ));
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn a_profile_named_phi_or_wrong_private_key_cannot_supply_domain_authority() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, proof, ark) = setup(&mut store);
    let profile = OperationId::from_bytes([22; 16]);
    store
        .stage_key_operation(
            store.token(),
            profile,
            &proof,
            &Intent::Adopt {
                profile: phi_core::ids::ProfileUuid::new("phi".into()).unwrap(),
                local_is_default: false,
            },
            &private,
        )
        .unwrap();
    let get = store
        .issue_key_read(store.token(), profile, &proof)
        .unwrap();
    let cipher = profiles::seal(
        &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
        "Profile",
        None,
        &ark,
    )
    .unwrap();
    store
        .finish_key_read(get, ReadResult::Envelope(&cipher), &private)
        .unwrap();
    assert!(matches!(
        store.start_pairing_preview(store.token(), profile, &proof, 0),
        Err(Error::InvalidData)
    ));
    let id = store
        .start_pairing_preview(store.token(), domain(), &proof, 0)
        .unwrap();
    list(&mut store, &id, b"[]");
    let get = store.issue_pairing_page(store.token(), &id, 0).unwrap();
    let before = f.scan();
    assert!(matches!(
        store.finish_pairing_page(
            get,
            HttpResponse {
                status: 200,
                body: &page()
            },
            &DevicePrivateKey::from_bytes(&[18; 32]).unwrap(),
            0
        ),
        Err(Error::Key(_))
    ));
    assert!(store.pairing_preview(store.token(), &id).is_err());
    assert_eq!(f.scan(), before);
}
