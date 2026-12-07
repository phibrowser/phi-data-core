use super::*;
use crate::data::space_deletion::{self as hide, Decision, Observation, Outcome, Work};

pub(super) fn review(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    operation: u8,
    id: &str,
) -> hide::Review {
    let h = begin(store, private, proof);
    finish(store, &h, private, &page(b"hide-review", false, &[])).unwrap();
    store
        .begin_sync_space_hide(
            store.token(),
            &h,
            OperationId::from_bytes([operation; 16]),
            SpaceUuid::new(id.into()).unwrap(),
            0,
        )
        .unwrap()
}
pub(super) fn eligible(review: &hide::Review) -> Observation {
    Observation::Present {
        local: review.local().clone(),
        importing: false,
    }
}
pub(super) fn remote_delete(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    id: &str,
) {
    let key = EntityKey::from_payload(&payload(id, "account-default", "", "V", 0)).unwrap();
    let h = begin(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(
            b"hide-source",
            false,
            &[entity(&key.tag().unwrap(), 2, true, &[])],
        ),
    )
    .unwrap();
}
#[test]
fn space_hide_dispatches_once_and_only_exact_receipt_hides_rows_after_restart() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    land(
        &mut store,
        &private,
        &proof,
        1,
        &[payload("s", "account-default", "Retained", "V", 10)],
    );
    let local = local(&store, "s");
    remote_delete(&mut store, &private, &proof, "s");
    let r = review(&mut store, &private, &proof, 240, "s");
    let observed = eligible(&r);
    let Decision::Dispatch(a) = store
        .finish_sync_space_hide_review(r, observed, 0, 1000)
        .unwrap()
    else {
        panic!("eligible ordinary Space")
    };
    assert!(!a.is_lookup());
    let exact = a.request().clone();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT visibility FROM spaces WHERE local_id=?",
                [&local],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    store
        .finish_sync_space_hide(a, Outcome::Unknown, 0, 1100)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let Work::Lookup(a) = store
        .lookup_sync_space_hide(store.token(), OperationId::from_bytes([240; 16]), 0)
        .unwrap()
    else {
        panic!("lookup only")
    };
    assert!(a.is_lookup());
    assert_eq!(a.request(), &exact);
    let done = store
        .finish_sync_space_hide(a, Outcome::Hidden, 0, 2000)
        .unwrap();
    assert_eq!(done.stage, hide::Stage::Applied);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT visibility FROM spaces WHERE local_id=?",
                [&local],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT pending_tombstone,hidden,deleted_at_ms FROM entity_cursors WHERE kind=2",
                [],
                |r| Ok((
                    r.get::<_, bool>(0)?,
                    r.get::<_, bool>(1)?,
                    r.get::<_, i64>(2)?
                ))
            )
            .unwrap(),
        (false, true, 2000)
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM space_mappings", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(matches!(
        store
            .lookup_sync_space_hide(store.token(), OperationId::from_bytes([240; 16]), 0)
            .unwrap(),
        Work::Done(_)
    ));
}

#[test]
fn space_hide_import_and_default_last_space_guards_do_not_create_host_effects() {
    for (id, importing) in [("s", true), ("default-space", false)] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        land(
            &mut store,
            &private,
            &proof,
            1,
            &[payload(id, "account-default", "Only", "V", 10)],
        );
        remote_delete(&mut store, &private, &proof, id);
        let r = review(&mut store, &private, &proof, 240, id);
        let observed = Observation::Present {
            local: r.local().clone(),
            importing,
        };
        assert!(matches!(
            store
                .finish_sync_space_hide_review(r, observed, 0, 1000)
                .unwrap(),
            Decision::Deferred(_)
        ));
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM host_effects WHERE kind=5", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap(),
            0
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn definite_failed_retreat_keeps_rows_visible_and_requires_a_new_effect_for_retry() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    land(
        &mut store,
        &private,
        &proof,
        1,
        &[payload("s", "account-default", "Only", "V", 10)],
    );
    remote_delete(&mut store, &private, &proof, "s");
    let r = review(&mut store, &private, &proof, 240, "s");
    let observed = eligible(&r);
    let Decision::Dispatch(a) = store
        .finish_sync_space_hide_review(r, observed, 0, 1000)
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_sync_space_hide(a, Outcome::NotHidden, 0, 2000)
        .unwrap();
    assert!(matches!(
        store
            .lookup_sync_space_hide(store.token(), OperationId::from_bytes([240; 16]), 0)
            .unwrap(),
        Work::Done(_)
    ));
    assert!(
        store
            .db
            .query_row(
                "SELECT pending_tombstone FROM entity_cursors WHERE kind=2",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT visibility FROM spaces", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    let r = review(&mut store, &private, &proof, 241, "s");
    let observed = eligible(&r);
    let Decision::Dispatch(a) = store
        .finish_sync_space_hide_review(r, observed, 0, 3000)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(a.request().operation, OperationId::from_bytes([241; 16]));
    store
        .finish_sync_space_hide(a, Outcome::Hidden, 0, 4000)
        .unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn hide_review_rejects_stale_view_wrong_local_expiry_and_unavailable_observation() {
    for case in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        land(
            &mut store,
            &private,
            &proof,
            1,
            &[payload("s", "account-default", "Only", "V", 10)],
        );
        remote_delete(&mut store, &private, &proof, "s");
        let r = review(&mut store, &private, &proof, 240, "s");
        let observed = match case {
            1 => Observation::Present {
                local: LocalSpaceId::new("wrong".into()).unwrap(),
                importing: false,
            },
            3 => Observation::Unavailable,
            _ => eligible(&r),
        };
        if case == 0 {
            store.commit_lifecycle(|_| Ok(())).unwrap()
        }
        assert!(
            store
                .finish_sync_space_hide_review(
                    r,
                    observed,
                    if case == 2 { 120000 } else { 0 },
                    1000
                )
                .is_err()
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM host_effects WHERE kind=5", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap(),
            0
        );
    }
}
#[test]
fn hide_reservation_and_receipt_each_commit_atomically_at_row_sequence_and_commit_faults() {
    for terminal in [false, true] {
        for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            land(
                &mut store,
                &private,
                &proof,
                1,
                &[payload("s", "account-default", "Only", "V", 10)],
            );
            remote_delete(&mut store, &private, &proof, "s");
            let r = review(&mut store, &private, &proof, 240, "s");
            let observed = eligible(&r);
            if terminal {
                let Decision::Dispatch(a) = store
                    .finish_sync_space_hide_review(r, observed, 0, 1000)
                    .unwrap()
                else {
                    panic!()
                };
                store.failure = Some(failure);
                assert!(
                    store
                        .finish_sync_space_hide(a, Outcome::Hidden, 0, 2000)
                        .is_err()
                );
            } else {
                store.failure = Some(failure);
                assert!(
                    store
                        .finish_sync_space_hide_review(r, observed, 0, 1000)
                        .is_err()
                );
            }
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let committed = failure == Failure::Commit;
            let stage: Option<i64> = store
                .db
                .query_row("SELECT stage FROM host_effects WHERE kind=5", [], |r| {
                    r.get(0)
                })
                .optional()
                .unwrap();
            assert_eq!(
                stage,
                if terminal {
                    Some(if committed { 3 } else { 2 })
                } else if committed {
                    Some(2)
                } else {
                    None
                }
            );
            assert_eq!(
                store
                    .db
                    .query_row("SELECT visibility FROM spaces", [], |r| r.get::<_, i64>(0))
                    .unwrap(),
                i64::from(terminal && committed)
            );
            if stage == Some(2) {
                assert!(matches!(
                    store
                        .lookup_sync_space_hide(
                            store.token(),
                            OperationId::from_bytes([240; 16]),
                            0
                        )
                        .unwrap(),
                    Work::Lookup(_)
                ))
            }
        }
    }
}
#[test]
fn exact_outstanding_receipt_survives_newer_tombstone_live_and_quarantine() {
    for quarantine in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        land(
            &mut store,
            &private,
            &proof,
            1,
            &[payload("s", "account-default", "Keep", "V", 10)],
        );
        remote_delete(&mut store, &private, &proof, "s");
        let r = review(&mut store, &private, &proof, 240, "s");
        let observed = eligible(&r);
        let Decision::Dispatch(a) = store
            .finish_sync_space_hide_review(r, observed, 0, 1000)
            .unwrap()
        else {
            panic!()
        };
        let k = EntityKey::from_payload(&payload("s", "account-default", "", "V", 0)).unwrap();
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"new-delete",
                false,
                &[entity(&k.tag().unwrap(), 3, true, &[])],
            ),
        )
        .unwrap();
        land(
            &mut store,
            &private,
            &proof,
            if quarantine { 3 } else { 4 },
            &[payload("s", "account-default", "Ignore", "V", 20)],
        );
        store
            .finish_sync_space_hide(a, Outcome::Hidden, 0, 2000)
            .unwrap();
        assert_eq!(
            store
                .db
                .query_row("SELECT name,visibility FROM spaces", [], |r| Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?
                )))
                .unwrap(),
            ("Keep".into(), 1)
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT server_version FROM entity_cursors WHERE kind=2",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            if quarantine { 2 } else { 3 }
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
#[test]
fn hide_receipt_missing_or_mutated_binding_refuses_reopen() {
    for case in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        land(
            &mut store,
            &private,
            &proof,
            1,
            &[payload("s", "account-default", "Keep", "V", 10)],
        );
        remote_delete(&mut store, &private, &proof, "s");
        let r = review(&mut store, &private, &proof, 240, "s");
        let observed = eligible(&r);
        let Decision::Dispatch(a) = store
            .finish_sync_space_hide_review(r, observed, 0, 1000)
            .unwrap()
        else {
            panic!()
        };
        if case == 0 {
            store
                .finish_sync_space_hide(a, Outcome::Hidden, 0, 2000)
                .unwrap();
            store
                .db
                .execute("DELETE FROM host_effects WHERE kind=5", [])
                .unwrap();
        } else if case == 1 {
            store
                .db
                .execute("UPDATE host_effects SET response=X'00' WHERE kind=5", [])
                .unwrap();
        } else if case == 2 {
            store
                .db
                .execute(
                    "UPDATE spaces SET created_at=?",
                    [TimestampValue(
                        phi_core::timestamp::LocalTimestamp::from_unix_milliseconds(777),
                    )],
                )
                .unwrap();
        } else {
            store
                .db
                .execute(
                    "UPDATE space_mappings SET mapping_revision=mapping_revision+1",
                    [],
                )
                .unwrap();
        }
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err());
    }
}
#[test]
fn unknown_hide_blocks_cleanup_and_terminal_history_survives_actual_retirement() {
    for hidden in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        land(
            &mut store,
            &private,
            &proof,
            1,
            &[payload("s", "account-default", "Keep", "V", 10)],
        );
        remote_delete(&mut store, &private, &proof, "s");
        let r = review(&mut store, &private, &proof, 240, "s");
        let observed = eligible(&r);
        let Decision::Dispatch(a) = store
            .finish_sync_space_hide_review(r, observed, 0, 1000)
            .unwrap()
        else {
            panic!()
        };
        let cleanup = OperationId::from_bytes([233; 16]);
        store
            .stage_sync_cleanup(
                store.token(),
                cleanup,
                OperationId::from_bytes([191; 16]),
                cleanup::Mode::Reconfigure,
            )
            .unwrap();
        cleanup_tests::quiesce(&mut store, cleanup);
        assert!(matches!(
            store.retire_local_sync_metadata(store.token(), cleanup),
            Err(Error::CleanupPendingNativeEffects)
        ));
        store
            .finish_sync_space_hide(
                a,
                if hidden {
                    Outcome::Hidden
                } else {
                    Outcome::NotHidden
                },
                0,
                2000,
            )
            .unwrap();
        cleanup_tests::quiesce(&mut store, cleanup);
        store
            .retire_local_sync_metadata(store.token(), cleanup)
            .unwrap();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store
                .lookup_sync_space_hide(store.token(), OperationId::from_bytes([240; 16]), 0)
                .unwrap(),
            Work::Done(_)
        ));
        assert_eq!(
            store
                .db
                .query_row("SELECT visibility FROM spaces", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            i64::from(hidden)
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM unreadable_arrivals", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}
#[test]
fn default_without_physical_row_still_fences_all_profile_aliases_until_terminal_failure() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    remote_delete(&mut store, &private, &proof, "default-space");
    let profile = LocalProfileId::new("Default".into()).unwrap();
    assert!(writable_owner(&store.db, &profile, &SpaceRef::Default).unwrap());
    let r = review(&mut store, &private, &proof, 240, "default-space");
    let observed = eligible(&r);
    let Decision::Dispatch(a) = store
        .finish_sync_space_hide_review(r, observed, 0, 1000)
        .unwrap()
    else {
        panic!()
    };
    assert!(!writable_owner(&store.db, &profile, &SpaceRef::Default).unwrap());
    store
        .finish_sync_space_hide(a, Outcome::NotHidden, 0, 2000)
        .unwrap();
    assert!(writable_owner(&store.db, &profile, &SpaceRef::Default).unwrap());
    let r = review(&mut store, &private, &proof, 241, "default-space");
    let observed = eligible(&r);
    let Decision::Dispatch(a) = store
        .finish_sync_space_hide_review(r, observed, 0, 3000)
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_sync_space_hide(a, Outcome::Hidden, 0, 4000)
        .unwrap();
    assert!(!writable_owner(&store.db, &profile, &SpaceRef::Default).unwrap());
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM spaces", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert!(!writable_owner(&store.db, &profile, &SpaceRef::Default).unwrap());
}

#[test]
fn retired_review_cannot_dispatch_and_lookup_nonce_supersedes_old_callbacks() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    land(
        &mut store,
        &private,
        &proof,
        1,
        &[payload("s", "account-default", "Keep", "V", 10)],
    );
    remote_delete(&mut store, &private, &proof, "s");
    let r = review(&mut store, &private, &proof, 240, "s");
    let observed = eligible(&r);
    let new_round = begin(&mut store, &private, &proof);
    assert!(matches!(
        store.finish_sync_space_hide_review(r, observed, 0, 1000),
        Err(Error::StaleSession)
    ));
    finish(
        &mut store,
        &new_round,
        &private,
        &page(b"replacement-round", false, &[]),
    )
    .unwrap();
    let r = review(&mut store, &private, &proof, 240, "s");
    let observed = eligible(&r);
    let Decision::Dispatch(a) = store
        .finish_sync_space_hide_review(r, observed, 0, 1000)
        .unwrap()
    else {
        panic!()
    };
    let Work::Lookup(lookup) = store
        .lookup_sync_space_hide(store.token(), OperationId::from_bytes([240; 16]), 0)
        .unwrap()
    else {
        panic!()
    };
    assert!(matches!(
        store.finish_sync_space_hide(a, Outcome::Hidden, 0, 2000),
        Err(Error::StaleSession)
    ));
    store
        .finish_sync_space_hide(lookup, Outcome::Hidden, 0, 2000)
        .unwrap();
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM host_effects WHERE kind=5", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap(),
        1
    );
}

#[test]
fn default_alias_bookmark_and_rule_commands_are_fenced_without_blocking_unrelated_rules() {
    use phi_core::rules::{Content, Create, Request as RuleRequest, Target};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    remote_delete(&mut store, &private, &proof, "default-space");
    let r = review(&mut store, &private, &proof, 240, "default-space");
    let observed = eligible(&r);
    let Decision::Dispatch(a) = store
        .finish_sync_space_hide_review(r, observed, 0, 1000)
        .unwrap()
    else {
        panic!()
    };
    let mut rename = request(242, "Held rename");
    rename.expected_revision = None;
    let outcome = store.execute_at(store.token(), &rename, date()).unwrap();
    assert!(matches!(
        outcome,
        crate::data::Outcome::Rejected {
            reason: Rejection::UnavailableOwner,
            ..
        }
    ));
    for (op, target, blocked) in [(243, Target::Default, true), (244, Target::Kiosk, false)] {
        let mut command = request(op, "ignored");
        command.expected_revision = None;
        command.command = Command::EditRules(RuleRequest {
            creates: vec![Create {
                content: Content {
                    host: "example.test".into(),
                    path: Some("/".into()),
                    ask: false,
                },
                target,
                index: None,
            }],
            ..Default::default()
        });
        let outcome = store.execute_at(store.token(), &command, date()).unwrap();
        assert_eq!(
            matches!(
                outcome,
                crate::data::Outcome::Rejected {
                    reason: Rejection::UnavailableOwner,
                    ..
                }
            ),
            blocked
        );
    }
    store
        .finish_sync_space_hide(a, Outcome::Hidden, 0, 2000)
        .unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn quarantined_original_request_never_falls_back_to_an_older_matched_tombstone() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    land(
        &mut store,
        &private,
        &proof,
        1,
        &[payload("s", "account-default", "Keep", "V", 10)],
    );
    remote_delete(&mut store, &private, &proof, "s");
    let key = EntityKey::from_payload(&payload("s", "account-default", "", "V", 0)).unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"newer-delete",
            false,
            &[entity(&key.tag().unwrap(), 3, true, &[])],
        ),
    )
    .unwrap();
    let r = review(&mut store, &private, &proof, 240, "s");
    let observed = eligible(&r);
    let Decision::Dispatch(a) = store
        .finish_sync_space_hide_review(r, observed, 0, 1000)
        .unwrap()
    else {
        panic!()
    };
    land(
        &mut store,
        &private,
        &proof,
        3,
        &[payload("s", "account-default", "Contradiction", "V", 30)],
    );
    store
        .finish_sync_space_hide(a, Outcome::Hidden, 0, 2000)
        .unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT server_version FROM entity_cursors WHERE kind=2",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        3
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[path = "data_sync_space_purge_tests.rs"]
mod purge_tests;

#[test]
fn the_pending_space_hides_list_what_waits_for_the_host_and_nothing_else() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let space = |id: &str| SpaceUuid::new(id.into()).unwrap();
    let operation = |byte: u8| OperationId::from_bytes([byte; 16]);
    land(
        &mut store,
        &private,
        &proof,
        1,
        &[
            payload("a", "account-default", "First", "V", 10),
            payload("b", "account-default", "Second", "W", 10),
        ],
    );
    // Live Spaces wait for nothing.
    assert_eq!(
        store.pending_sync_space_hides(store.token()).unwrap(),
        hide::PendingHides::default()
    );
    // The account deletes both: each waits for its hide, in identity order.
    remote_delete(&mut store, &private, &proof, "b");
    remote_delete(&mut store, &private, &proof, "a");
    let listed = |store: &Store<'_, '_>| store.pending_sync_space_hides(store.token()).unwrap();
    assert_eq!(
        listed(&store),
        hide::PendingHides {
            unanswered: vec![],
            spaces: vec![space("a"), space("b")],
        }
    );
    // A review writes nothing, so the list stands.
    let r = review(&mut store, &private, &proof, 241, "a");
    assert_eq!(listed(&store).spaces, [space("a"), space("b")]);
    // A dispatch without an answer moves its Space to the unanswered hides,
    // also after a restart.
    let observed = eligible(&r);
    let Decision::Dispatch(a) = store
        .finish_sync_space_hide_review(r, observed, 0, 1000)
        .unwrap()
    else {
        panic!("dispatch")
    };
    store
        .finish_sync_space_hide(a, Outcome::Unknown, 0, 1100)
        .unwrap();
    let waiting = hide::PendingHides {
        unanswered: vec![operation(241)],
        spaces: vec![space("b")],
    };
    assert_eq!(listed(&store), waiting);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(listed(&store), waiting);
    // A host that did not hide ends that operation: the Space waits for a
    // new hide again.
    let Work::Lookup(a) = store
        .lookup_sync_space_hide(store.token(), operation(241), 0)
        .unwrap()
    else {
        panic!("lookup")
    };
    store
        .finish_sync_space_hide(a, Outcome::NotHidden, 0, 1200)
        .unwrap();
    assert_eq!(
        listed(&store),
        hide::PendingHides {
            unanswered: vec![],
            spaces: vec![space("a"), space("b")],
        }
    );
    // A hide that the host did takes its Space off the list.
    let proof = fresh(&mut store, &private);
    let r = review(&mut store, &private, &proof, 242, "a");
    let observed = eligible(&r);
    let Decision::Dispatch(a) = store
        .finish_sync_space_hide_review(r, observed, 0, 1300)
        .unwrap()
    else {
        panic!("dispatch")
    };
    store
        .finish_sync_space_hide(a, Outcome::Hidden, 0, 1400)
        .unwrap();
    assert_eq!(
        listed(&store),
        hide::PendingHides {
            unanswered: vec![],
            spaces: vec![space("b")],
        }
    );
    // The list is durable state: a new mount reads the same.
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(listed(&store).spaces, [space("b")]);
}
