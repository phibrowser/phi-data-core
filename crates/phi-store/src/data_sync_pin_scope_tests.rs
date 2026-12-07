//! Scope admission against actual page/request owners, with synthetic transport.
use super::*;
#[path = "data_sync_accept_g4_tests.rs"]
mod accept_g4;
#[path = "data_sync_pin_dormant_scope_tests.rs"]
mod dormant_scope;
#[path = "data_sync_pin_initial_scope_tests.rs"]
pub(in crate::data::tests) mod initial;
#[path = "data_sync_pin_live_scope_tests.rs"]
mod retained_live;
#[path = "data_sync_pin_source_scope_tests.rs"]
mod source_scope;

#[test]
fn scope_retires_only_an_unsent_request_without_losing_the_live_claim_or_intent() {
    use crate::data::pin_scope::follower::{Progress, Trigger};
    for (failure, unproven) in [
        (None, false),
        (Some(Failure::SyncCommit(0)), false),
        (Some(Failure::SyncCommit(1)), false),
        (Some(Failure::Commit), false),
        (None, true),
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &pin("scope-unsent", "", "V", 300))],
        );
        claim_tests::settle_empty(&mut store, &h, &private);
        edit(&mut store, "scope-unsent", 205);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"prepare-unsent-scope", false, &[]),
        )
        .unwrap();
        let Preparation::Ready(prepared) = store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([210; 16]),
                &private,
            )
            .unwrap()
        else {
            panic!("live Pin preparation")
        };
        let batch = BatchId::from_bytes([210; 16]);
        let original = journal::read(&store.db, batch).unwrap().unwrap();
        assert_eq!(original.status, journal::Status::Prepared);
        assert!(
            original
                .artifact
                .record()
                .entries
                .iter()
                .all(|e| e.snapshot.key.kind == Kind::Pin && !e.snapshot.deleted)
        );
        if unproven {
            // A legacy mismatch without an authored decision is an opaque gate,
            // not evidence authorizing withdrawal of the immutable request.
            store
                .commit_lifecycle(|db| {
                    db.execute("UPDATE data_settings SET desired_pin_scope=1", [])?;
                    Ok(())
                })
                .unwrap();
            let before = f.scan();
            assert!(matches!(
                store
                    .prepare_sync_next(
                        store.token(),
                        &h,
                        OperationId::from_bytes([215; 16]),
                        &private
                    )
                    .unwrap(),
                Preparation::Blocked(publish::Block::PinScope)
            ));
            assert_eq!(f.scan(), before);
            assert_eq!(
                journal::read(&store.db, batch).unwrap().unwrap().status,
                journal::Status::Prepared
            );
            store
                .commit_lifecycle(|db| {
                    db.execute("UPDATE data_settings SET desired_pin_scope=0", [])?;
                    Ok(())
                })
                .unwrap();
            drop(store);
            Store::open(&mut control, &f.path).unwrap();
            continue;
        }
        let old_row = local(&store.db, "scope-unsent");
        let pending = request_scope(&mut store, phi_core::pins::Scope::Profile);
        let before = f.scan();
        assert!(matches!(
            store
                .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
                .unwrap(),
            Progress::Waiting(_)
        ));
        assert_eq!(f.scan(), before);
        store.failure = failure;
        let result = store.prepare_sync_next(
            store.token(),
            &h,
            OperationId::from_bytes([215; 16]),
            &private,
        );
        if failure.is_some() {
            assert!(result.is_err(), "{failure:?}: {result:?}");
            if failure != Some(Failure::Commit) {
                assert_eq!(f.scan(), before);
            }
        } else {
            assert!(matches!(
                result.unwrap(),
                Preparation::Blocked(publish::Block::PinScope)
            ));
            assert_eq!(
                journal::read(&store.db, batch).unwrap().unwrap().status,
                journal::Status::WithdrawnUnsent
            );
            let after = f.scan();
            assert!(
                store
                    .issue_sync_commit(store.token(), prepared, &private)
                    .is_err(),
                "a withdrawn dispatch capability must not issue bytes"
            );
            assert_eq!(f.scan(), after);
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"resume-unsent-scope", false, &[]),
        )
        .unwrap();
        assert!(matches!(
            store
                .prepare_sync_next(
                    store.token(),
                    &h,
                    OperationId::from_bytes([216; 16]),
                    &private
                )
                .unwrap(),
            Preparation::Blocked(publish::Block::PinScope)
        ));
        let withdrawn = journal::read(&store.db, batch).unwrap().unwrap();
        assert_eq!(withdrawn.status, journal::Status::WithdrawnUnsent);
        assert_eq!(withdrawn.attempt, 0);
        assert_eq!(withdrawn.artifact.record(), original.artifact.record());
        assert_eq!(
            store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .pending,
            Some(pending)
        );
        assert!(matches!(
            store
                .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
                .unwrap(),
            Progress::Applied { .. }
        ));
        assert_eq!(local(&store.db, "scope-unsent"), old_row);
        assert!(store.db.query_row("SELECT server_version=1 AND local_claim=? FROM entity_cursors WHERE kind=4 AND identity=?", params![old_row,key("scope-unsent")], |r|r.get::<_,bool>(0)).unwrap());
        assert_eq!(store.db.query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3 AND title='Accepted local title 205'", [], |r|r.get::<_,i64>(0)).unwrap(), 2, "source backup and converted copy keep the local intent");
        let after = f.scan();
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
        assert_eq!(f.scan(), after);
    }
}

#[test]
fn scope_follower_resumes_after_real_inflight_ack_or_exact_restart_retry() {
    use crate::data::pin_scope::follower::{Progress, Trigger};
    for restart in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &pin("scope-unknown", "", "V", 300))],
        );
        claim_tests::settle_empty(&mut store, &h, &private);
        edit(&mut store, "scope-unknown", 205);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"before-unknown-scope", false, &[]),
        )
        .unwrap();
        let (attempt, original) = issue(&mut store, &h, &private, 210);
        let old_row = local(&store.db, "scope-unknown");
        let captured_scope = crate::data::pins::publication::context(&store.db).unwrap();
        let pending = request_scope(&mut store, phi_core::pins::Scope::Profile);
        let before = f.scan();
        assert!(matches!(
            store
                .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
                .unwrap(),
            Progress::Waiting(_)
        ));
        assert_eq!(
            f.scan(),
            before,
            "automatic wait cannot add a rejected receipt or consume the request"
        );
        assert!(!crate::data::pins::publication::current(&store.db, captured_scope).unwrap());
        let attempt = if restart {
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
            let proof = fresh(&mut store, &private);
            let h = begin(&mut store, &private, &proof);
            finish(
                &mut store,
                &h,
                &private,
                &page(b"unknown-scope-recovery", false, &[]),
            )
            .unwrap();
            let (retry, replay) = issue(&mut store, &h, &private, 215);
            assert_eq!(replay.artifact.record(), original.artifact.record());
            assert_eq!(retry.body(), original.artifact.record().exact_request);
            retry
        } else {
            attempt
        };
        assert_eq!(
            complete(&mut store, attempt, &original, 2, 1).unwrap(),
            publish::Progress::Accepted
        );
        assert_eq!(
            store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .pending,
            Some(pending)
        );
        let applied = store
            .follow_pin_scope_at(store.token(), 1, Trigger::ExplicitRetry, Some(date()))
            .unwrap();
        let Progress::Applied {
            operation,
            revision,
        } = applied
        else {
            panic!("exact ACK must release scope following: {applied:?}")
        };
        assert_eq!(local(&store.db, "scope-unknown"), old_row);
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!(state.actual, phi_core::pins::Scope::Profile);
        assert!(state.pending.is_none());
        assert!(
            !crate::data::pins::publication::current(&store.db, captured_scope).unwrap(),
            "old round cannot publish converted pins"
        );
        let after = f.scan();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let receipt = store.receipt(store.token(), operation).unwrap().unwrap();
        assert_eq!(receipt, Outcome::Changed(revision));
        assert_eq!(
            store
                .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
                .unwrap(),
            Progress::Stable
        );
        assert_eq!(f.scan(), after);
    }
}

#[test]
fn scope_after_actual_pin_ack_accepts_superseded_input_without_a_fabricated_pull() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &pin("ack-scope", "", "V", 300))],
    );
    claim_tests::settle_empty(&mut store, &h, &private);
    edit(&mut store, "ack-scope", 205);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"ack-only-round", false, &[]),
    )
    .unwrap();
    let (attempt, sent) = issue(&mut store, &h, &private, 210);
    assert_eq!(
        complete(&mut store, attempt, &sent, 2, 1).unwrap(),
        publish::Progress::Accepted
    );
    assert_eq!(store.db.query_row("SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=4 AND resolved_by_version=2", [], |r|r.get::<_,i64>(0)).unwrap(),1);
    assert_eq!(store.db.query_row("SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND server_version=2", [], |r|r.get::<_,i64>(0)).unwrap(),0);
    let pending = request_scope(&mut store, phi_core::pins::Scope::Profile);
    let apply = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([248; 16]),
        expected_revision: None,
        command: Command::ApplyPinScope(phi_core::pins::scope::ApplyScope {
            transition: pending.operation,
            desired_revision: pending.revision,
        }),
    };
    let key = Key::new("ack-scope".into(), PinOwner::App).unwrap();
    let evidence = crate::pin_repairs::cursor::capture(&store.db, &key)
        .unwrap()
        .expect("closed ACK cursor");
    let cursor = crate::pin_repairs::cursor::decode(&evidence.bytes).unwrap();
    assert!(
        journal::has_live_claim_receipt(
            &store.db,
            &phi_core::sync::prepared::EntityKey {
                kind: Kind::Pin,
                identity: key.encode()
            },
            (&cursor.context.0, cursor.context.1),
            cursor.claim.as_str(),
            (cursor.server.as_str(), 2)
        )
        .unwrap(),
        "exact ACK proof"
    );
    let entity_key = phi_core::sync::prepared::EntityKey {
        kind: Kind::Pin,
        identity: key.encode(),
    };
    for (birthday, epoch, local, server, version) in [
        (
            "other-account",
            cursor.context.1,
            cursor.claim.as_str(),
            cursor.server.as_str(),
            2,
        ),
        (
            cursor.context.0.as_str(),
            cursor.context.1 + 1,
            cursor.claim.as_str(),
            cursor.server.as_str(),
            2,
        ),
        (
            cursor.context.0.as_str(),
            cursor.context.1,
            "other-row",
            cursor.server.as_str(),
            2,
        ),
        (
            cursor.context.0.as_str(),
            cursor.context.1,
            cursor.claim.as_str(),
            "other-server",
            2,
        ),
        (
            cursor.context.0.as_str(),
            cursor.context.1,
            cursor.claim.as_str(),
            cursor.server.as_str(),
            3,
        ),
    ] {
        assert!(
            !journal::has_live_claim_receipt(
                &store.db,
                &entity_key,
                (birthday, epoch),
                local,
                (server, version)
            )
            .unwrap()
        );
    }
    let result = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
    let after = f.scan();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        result
    );
    assert_eq!(f.scan(), after);
}

#[test]
fn scope_existing_equal_version_echo_requires_exact_known_server_and_plaintext() {
    use phi_core::pins::scope::{
        ApplyScope, ChangeScope,
        repair::{Action, Choice, Decision},
    };
    for conflicting in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(&mut store, &private, &proof, &[]);
        claim_tests::settle_empty(&mut store, &h, &private);
        let row = claim_tests::create(&mut store, 1, false, 230).remove(0);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"first-pin-request", false, &[]),
        )
        .unwrap();
        let (attempt, sent) = issue(&mut store, &h, &private, 210);
        assert_eq!(
            complete(&mut store, attempt, &sent, 1, 1).unwrap(),
            publish::Progress::Accepted
        );
        let original: Vec<u8> = store
            .db
            .query_row(
                "SELECT server_payload FROM entity_cursors WHERE kind=4",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let pending = request_scope(&mut store, phi_core::pins::Scope::Profile);
        let forward = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([248; 16]),
            expected_revision: None,
            command: Command::ApplyPinScope(ApplyScope {
                transition: pending.operation,
                desired_revision: pending.revision,
            }),
        };
        assert!(matches!(
            store.execute_at(store.token(), &forward, date()).unwrap(),
            Outcome::Changed(_)
        ));
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        let change = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([243; 16]),
            expected_revision: None,
            command: Command::ChangePinScope(ChangeScope {
                source: state.actual,
                target: phi_core::pins::Scope::App,
                generation: state.generation,
                preferred_profile: None,
                preferred_space: None,
            }),
        };
        assert!(matches!(
            store.execute_at(store.token(), &change, date()).unwrap(),
            Outcome::PinScopeRequested { .. }
        ));
        let before = crate::pin_evidence::capture_in_view(
            &store.db,
            store.token.store,
            StoreRevision::new(header(&store.db).unwrap().0).unwrap(),
            std::slice::from_ref(&row),
        )
        .unwrap()
        .remove(0)
        .original;
        let mut payload = PhiEntity::decode(&original).unwrap();
        if conflicting == 1 {
            let Some(EntityKind::PinTab(pin)) = &mut payload.kind else {
                panic!()
            };
            pin.title = Some(SettingValue::string(
                "Contradictory same version",
                9_000_000,
            ));
        }
        let mut incoming = arrival(1, &payload.encode());
        if conflicting == 2 {
            let decoded = wire::updates::decode_entity(&incoming).unwrap();
            let prefix = bytes(1, decoded.id.as_bytes());
            incoming = [
                bytes(1, b"different-server"),
                incoming[prefix.len()..].to_vec(),
            ]
            .concat();
        }
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"equal-version-echo", false, &[incoming]),
        )
        .unwrap();
        if conflicting != 0 {
            let state = f.scan();
            assert!(matches!(
                store.capture_pin_scope_repair(store.token()),
                Err(Error::UnsupportedState) | Ok(None)
            ));
            assert_eq!(f.scan(), state);
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT server_payload FROM entity_cursors WHERE kind=4",
                        [],
                        |r| r.get::<_, Vec<u8>>(0)
                    )
                    .unwrap(),
                original
            );
            continue;
        }
        let record = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .unwrap();
        let choice = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([245; 16]),
            expected_revision: None,
            command: Command::RecordPinRepairDecision(Decision {
                case: record.case,
                evidence_digest: record.digest,
                generation: record.pending.intent.generation,
                sources: record.sources.clone(),
                choices: record
                    .contributions
                    .iter()
                    .cloned()
                    .map(|contribution| Choice {
                        contribution,
                        action: Action::Archive,
                    })
                    .collect(),
            }),
        };
        assert!(matches!(
            store.execute_at(store.token(), &choice, date()).unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let pending = store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .pending
            .unwrap();
        let apply = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([244; 16]),
            expected_revision: None,
            command: Command::ApplyPinScope(ApplyScope {
                transition: pending.operation,
                desired_revision: pending.revision,
            }),
        };
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
        let after = crate::pin_evidence::capture_in_view(
            &store.db,
            store.token.store,
            StoreRevision::new(header(&store.db).unwrap().0).unwrap(),
            std::slice::from_ref(&row),
        )
        .unwrap()
        .remove(0)
        .original;
        let old = crate::pin_evidence::decode_original(&before).unwrap();
        let next = crate::pin_evidence::decode_original(&after).unwrap();
        for id in [4, 5, 9, 14, 26, 28, 31] {
            assert_eq!(
                old.pin().iter().find(|c| c.id() == id).unwrap().value(),
                next.pin().iter().find(|c| c.id() == id).unwrap().value(),
                "version-only echo changed column {id}"
            );
        }
        // Ordinary landing retires the already acknowledged local field intent
        // into the exact cursor baseline without new content or metadata work.
        assert_eq!(
            next.pin().iter().find(|c| c.id() == 35).unwrap().value(),
            rusqlite::types::ValueRef::Null
        );
        assert!(store.db.query_row("SELECT server_version=1 AND server_payload=reconciled_payload AND pending_outbound IS NULL FROM entity_cursors WHERE kind=4",[],|r|r.get::<_,bool>(0)).unwrap());
        let saved = f.scan();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), saved);
    }
}

#[test]
fn actual_pin_page_scope_conversion_preserves_claims_and_refuses_uncertain_publication() {
    for uncertain in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &pin("scope-source", "", "V", 300))],
        );
        claim_tests::settle_empty(&mut store, &h, &private);
        let old = local(&store.db, "scope-source");
        let original = if uncertain {
            edit(&mut store, "scope-source", 205);
            let h = drain(&mut store, &private, &proof, &[]);
            Some(issue(&mut store, &h, &private, 210).1)
        } else {
            None
        };
        if !uncertain {
            let key = Key::new("scope-source".into(), PinOwner::App).unwrap();
            assert!(
                crate::pin_repairs::cursor::capture(&store.db, &key)
                    .unwrap()
                    .is_some(),
                "live cursor is not closed"
            );
        }
        let pending = request_scope(&mut store, phi_core::pins::Scope::Profile);
        let command = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([248; 16]),
            expected_revision: None,
            command: Command::ApplyPinScope(phi_core::pins::scope::ApplyScope {
                transition: pending.operation,
                desired_revision: pending.revision,
            }),
        };
        let done = store.execute_at(store.token(), &command, date()).unwrap();
        if uncertain {
            assert!(matches!(
                done,
                Outcome::Rejected {
                    reason: Rejection::ScopeApplicationBlocked,
                    ..
                }
            ));
        } else {
            assert!(matches!(done, Outcome::Changed(_)), "{done:?}");
        }
        assert_eq!(local(&store.db, "scope-source"), old);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &command, date()).unwrap(),
            done
        );
        if let Some(original) = original {
            let proof = fresh(&mut store, &private);
            let h = drain(&mut store, &private, &proof, &[]);
            let (_, retry) = issue(&mut store, &h, &private, 215);
            assert_eq!(
                retry.artifact.record().exact_request,
                original.artifact.record().exact_request
            );
            assert_eq!(
                retry.artifact.record().context.batch,
                original.artifact.record().context.batch
            );
        }
    }
}
