//! Remote Pin deletion through actual account pages and exact revival requests.
use super::*;

pub(super) fn death(id: &str, version: u64) -> Vec<u8> {
    let key = phi_core::sync::prepared::EntityKey {
        kind: Kind::Pin,
        identity: key(id),
    };
    entity(&key.tag().unwrap(), version, true, &[])
}

#[test]
fn a_remote_pin_death_removes_clean_and_rank_only_rows_without_echoing_a_local_delete() {
    for reorder in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        drain(
            &mut store,
            &private,
            &proof,
            &[
                arrival(1, &pin("delete-a", "", "V", 100)),
                arrival(1, &pin("delete-b", "", "W", 100)),
            ],
        );
        let a = local(&store.db, "delete-a");
        if reorder {
            let request = Request {
                store: store.token.store,
                operation: OperationId::from_bytes([230; 16]),
                expected_revision: None,
                command: Command::TransferPin(phi_core::pins::TransferRequest {
                    scope_generation: phi_core::ids::Generation::new(0).unwrap(),
                    transfer: phi_core::pins::Transfer {
                        id: LocalTabId::new(a.clone()).unwrap(),
                        source: phi_core::pins::Owner::App,
                        target: phi_core::pins::Owner::App,
                        partner_hint: None,
                        index: 2,
                        index_includes_source: true,
                    },
                }),
            };
            assert!(matches!(
                store.execute_at(store.token(), &request, date()).unwrap(),
                Outcome::Changed(_)
            ));
        }
        drain(&mut store, &private, &proof, &[death("delete-a", 2)]);
        assert!(
            !store
                .db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                    [&a],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap()
        );
        assert!(store.db.query_row("SELECT local_claim IS NULL AND server_version=2 AND server_payload IS NULL AND reconciled_payload IS NULL AND pending_outbound IS NULL AND deleted_at_ms IS NOT NULL AND pending_delete=0 FROM entity_cursors WHERE kind=4 AND identity=?",[key("delete-a")],|r|r.get::<_,bool>(0)).unwrap());
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM unmatched_tombstones", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        drain(&mut store, &private, &proof, &[death("delete-a", 2)]);
        assert!(
            !store
                .db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                    [&a],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap()
        );
        let reborn = pin("delete-a", "", "V", 200);
        drain(&mut store, &private, &proof, &[arrival(3, &reborn)]);
        assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND server_version=3 AND server_payload=? AND reconciled_payload=? AND deleted_at_ms IS NULL AND pending_delete=0 FROM entity_cursors WHERE kind=4 AND identity=?",params![reborn,reborn,key("delete-a")],|r|r.get::<_,bool>(0)).unwrap());
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn local_pin_content_yields_to_a_tombstone_then_revives_against_its_actual_version() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &pin("yield-pin", "", "V", 100))],
    );
    let original = local(&store.db, "yield-pin");
    edit(&mut store, "yield-pin", 230);
    drain(&mut store, &private, &proof, &[death("yield-pin", 2)]);
    assert!(store.db.query_row("SELECT local_claim=? AND server_version=2 AND server_payload IS NULL AND reconciled_payload IS NULL AND pending_outbound IS NOT NULL AND deleted_at_ms IS NOT NULL AND pending_delete=0 FROM entity_cursors WHERE kind=4 AND identity=?",params![original,key("yield-pin")],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof, &[death("yield-pin", 2)]);
    let (a, j) = issue(&mut store, &h, &private, 210);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.base_server_version,
        2
    );
    complete(&mut store, a, &j, 3, 1).unwrap();
    assert_eq!(local(&store.db, "yield-pin"), original);
    assert!(store.db.query_row("SELECT server_version=3 AND deleted_at_ms IS NULL AND server_payload=reconciled_payload FROM entity_cursors WHERE kind=4 AND identity=?",[key("yield-pin")],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn deleting_a_pins_partner_preserves_the_survivors_wire_link_and_later_content() {
    for edited in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let b = pin("death-b", "death-a", "W", 100);
        drain(
            &mut store,
            &private,
            &proof,
            &[
                arrival(1, &pin("death-a", "death-b", "V", 100)),
                arrival(1, &b),
            ],
        );
        let physical = local(&store.db, "death-b");
        if edited {
            edit(&mut store, "death-b", 230);
        }
        let h = drain(&mut store, &private, &proof, &[death("death-a", 2)]);
        assert!(store.db.query_row("SELECT split_partner IS NULL AND layout IS NULL AND local_index=0 AND content_intent IS NULL FROM tab_rows WHERE local_id=?",[&physical],|r|r.get::<_,bool>(0)).unwrap());
        assert!(store.db.query_row("SELECT server_payload=? AND pending_partner_lineage=CAST('death-a' AS BLOB) FROM entity_cursors WHERE kind=4 AND identity=?",params![b,key("death-b")],|r|r.get::<_,bool>(0)).unwrap());
        if edited {
            let (a, j) = issue(&mut store, &h, &private, 210);
            let Some(EntityKind::PinTab(sent)) = PhiEntity::decode(
                j.artifact.record().entries[0]
                    .snapshot
                    .projection
                    .as_ref()
                    .unwrap(),
            )
            .unwrap()
            .kind
            else {
                panic!()
            };
            assert_eq!(value(&sent.title).str(), "Accepted local title 230");
            assert_eq!(value(&sent.split_partner_uuid).str(), "death-a");
            assert_eq!(value(&sent.split_partner_uuid).updated_at_ms, 100);
            complete(&mut store, a, &j, 2, 1).unwrap();
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn pin_pair_deletion_rows_receipts_and_marker_commit_atomically_at_every_boundary() {
    let mut failures: Vec<_> = (0..8).map(Failure::SyncPin).collect();
    failures.extend([
        Failure::SyncPage(0),
        Failure::SyncPage(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ]);
    for failure in failures {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        drain(
            &mut store,
            &private,
            &proof,
            &[
                arrival(1, &pin("atomic-a", "atomic-b", "V", 100)),
                arrival(1, &pin("atomic-b", "atomic-a", "W", 100)),
            ],
        );
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        store.failure = Some(failure);
        let raw = page(
            b"pin-pair-deleted",
            false,
            &[death("atomic-a", 2), death("atomic-b", 2)],
        );
        assert!(
            finish(&mut store, &h, &private, &raw).is_err(),
            "{failure:?}"
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let rows = store
            .db
            .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap();
        if failure == Failure::Commit {
            assert_eq!(rows, 0);
            assert_eq!(store.db.query_row("SELECT count(*) FROM entity_cursors WHERE kind=4 AND deleted_at_ms IS NOT NULL AND server_version=2",[],|r|r.get::<_,i64>(0)).unwrap(),2);
        } else {
            assert_eq!(rows, 2);
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        let proof = fresh(&mut store, &private);
        drain(
            &mut store,
            &private,
            &proof,
            &[death("atomic-a", 2), death("atomic-b", 2)],
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap(),
            0
        );
    }
}

#[test]
fn pin_death_withdraws_only_unsent_requests_and_waits_for_uncertain_outcomes() {
    for unknown in [false, true] {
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
            &[arrival(1, &pin("request-death", "", "V", 100))],
        );
        // Settle any non-Pin publication before capturing the tested request.
        claim_tests::settle_empty(&mut store, &h, &private);
        edit(&mut store, "request-death", 230);
        let h = drain(&mut store, &private, &proof, &[]);
        let Preparation::Ready(p) = store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([210; 16]),
                &private,
            )
            .unwrap()
        else {
            panic!()
        };
        let original = journal::read(&store.db, BatchId::from_bytes([210; 16]))
            .unwrap()
            .unwrap();
        if unknown {
            let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
            store.fail_sync_commit(a).unwrap();
        }
        let h = drain(&mut store, &private, &proof, &[death("request-death", 3)]);
        let retained = journal::read(&store.db, BatchId::from_bytes([210; 16]))
            .unwrap()
            .unwrap();
        assert_eq!(
            retained.status,
            if unknown {
                journal::Status::OutcomeUnknown
            } else {
                journal::Status::WithdrawnUnsent
            }
        );
        let (a, j) = issue(&mut store, &h, &private, 220);
        if unknown {
            assert_eq!(a.body(), original.artifact.record().exact_request);
            complete(&mut store, a, &j, 2, 1).unwrap();
            drain(&mut store, &private, &proof, &[]);
            assert!(store.db.query_row("SELECT local_claim IS NULL AND server_version=3 AND deleted_at_ms IS NOT NULL FROM entity_cursors WHERE kind=4 AND identity=?",[key("request-death")],|r|r.get::<_,bool>(0)).unwrap());
        } else {
            assert_eq!(
                j.artifact.record().entries[0].snapshot.base_server_version,
                3
            );
            complete(&mut store, a, &j, 4, 1).unwrap();
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn equal_version_live_after_pin_death_is_held_until_a_strictly_newer_actual_page() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &pin("ordered-death", "", "V", 100))],
    );
    drain(&mut store, &private, &proof, &[death("ordered-death", 2)]);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(2, &pin("ordered-death", "", "W", 200))],
    );
    assert!(store.db.query_row("SELECT local_claim IS NULL AND server_version=2 AND deleted_at_ms IS NOT NULL FROM entity_cursors WHERE kind=4 AND identity=?",[key("ordered-death")],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(3, &pin("ordered-death", "", "W", 200))],
    );
    let claim = local(&store.db, "ordered-death");
    let h = drain(&mut store, &private, &proof, &[death("ordered-death", 2)]);
    assert_eq!(local(&store.db, "ordered-death"), claim);
    edit(&mut store, "ordered-death", 230);
    let (a, j) = issue(&mut store, &h, &private, 210);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.base_server_version,
        3
    );
    complete(&mut store, a, &j, 4, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn a_consumed_pin_death_requires_its_matching_terminal_cursor_on_reopen() {
    for damage in [0, 1, 2, 3] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let raw = pin("receipt-death", "", "V", 100);
        drain(&mut store, &private, &proof, &[arrival(1, &raw)]);
        drain(&mut store, &private, &proof, &[death("receipt-death", 2)]);
        drop(store);
        let db = f.connection();
        match damage {
            0 => db
                .execute(
                    "UPDATE entity_cursors SET deleted_at_ms=NULL WHERE kind=4",
                    [],
                )
                .unwrap(),
            1 => db
                .execute(
                    "UPDATE entity_cursors SET server_id='different' WHERE kind=4",
                    [],
                )
                .unwrap(),
            2 => db
                .execute(
                    "UPDATE entity_cursors SET server_payload=?,server_provenance=3 WHERE kind=4",
                    [raw],
                )
                .unwrap(),
            _ => db
                .execute(
                    "UPDATE entity_cursors SET server_version=999 WHERE kind=4",
                    [],
                )
                .unwrap(),
        };
        drop(db);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err());
        assert_eq!(f.scan(), before);
    }
}

fn rejected_revival(code: u64, live: bool) {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &pin("rejected-revival", "", "V", 100))],
    );
    edit(&mut store, "rejected-revival", 230);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[death("rejected-revival", 2)],
    );
    let (a, j) = issue(&mut store, &h, &private, 210);
    complete(&mut store, a, &j, 3, code).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT server_version FROM entity_cursors WHERE kind=4 AND identity=?",
                [key("rejected-revival")],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        if code == 2 { 3 } else { 0 }
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof, &[]);
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([220; 16]),
                &private
            )
            .unwrap(),
        Preparation::NoChange
    ));
    let next_version = if code == 2 && live { 3 } else { 4 };
    let next = if live {
        arrival(next_version, &pin("rejected-revival", "", "W", 150))
    } else {
        death("rejected-revival", 4)
    };
    let h = drain(&mut store, &private, &proof, &[next]);
    let (a, j) = issue(&mut store, &h, &private, 225);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.base_server_version,
        next_version as i64
    );
    complete(&mut store, a, &j, next_version + 1, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rejected_pin_revival_keeps_exact_death_proof_after_invalid() {
    for live in [false, true] {
        rejected_revival(4, live)
    }
}

#[test]
fn rejected_pin_revival_keeps_exact_death_proof_after_conflict() {
    for live in [false, true] {
        rejected_revival(2, live)
    }
}

#[test]
fn local_unpin_after_a_yield_keeps_the_death_and_any_uncertain_revival() {
    // No attempt, an uncertain attempt, INVALID and a harvested conflict.
    for mode in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &pin("cancel-yield", "", "V", 100))],
        );
        edit(&mut store, "cancel-yield", 230);
        let h = drain(&mut store, &private, &proof, &[death("cancel-yield", 2)]);
        let sent = (mode != 0).then(|| issue(&mut store, &h, &private, 210));
        let sent = if mode >= 2 {
            let (a, j) = sent.unwrap();
            complete(&mut store, a, &j, 3, if mode == 2 { 4 } else { 2 }).unwrap();
            None
        } else {
            sent
        };
        let id = local(&store.db, "cancel-yield");
        let request = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([231; 16]),
            expected_revision: None,
            command: Command::DeletePin(phi_core::pins::Delete {
                only_this_pane: false,
                id: LocalTabId::new(id.clone()).unwrap(),
                owner: phi_core::pins::Owner::App,
                scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            }),
        };
        assert!(matches!(
            store
                .execute_at(store.token(), &request, date())
                .unwrap_or_else(|e| panic!("cancel mode {mode}: {e:?}")),
            Outcome::Changed(_)
        ));
        if let Some((a, j)) = sent {
            complete(&mut store, a, &j, 3, 1).unwrap();
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path)
            .unwrap_or_else(|e| panic!("reopen cancel mode {mode}: {e:?}"));
        assert!(
            !store
                .db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                    [id],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap()
        );
        let proof = fresh(&mut store, &private);
        drain(&mut store, &private, &proof, &[]);
        assert!(store.db.query_row("SELECT local_claim IS NULL AND pending_outbound IS NULL AND deleted_before_publish=0 AND pending_delete=? FROM entity_cursors WHERE kind=4 AND identity=?",params![mode == 1 || mode == 3,key("cancel-yield")],|r|r.get::<_,bool>(0)).unwrap());
    }
}

#[test]
fn pin_revival_receipts_keep_exact_death_history_at_every_transaction_boundary() {
    for code in [1, 2, 4] {
        for failure in [
            Failure::SyncMetadataReceipt(0),
            Failure::SyncCommit(0),
            Failure::SyncCommit(1),
            Failure::Row,
            Failure::Sequence,
            Failure::Commit,
        ] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            app_scope(&mut store);
            drain(
                &mut store,
                &private,
                &proof,
                &[arrival(1, &pin("atomic-revival", "", "V", 100))],
            );
            edit(&mut store, "atomic-revival", 230);
            let h = drain(&mut store, &private, &proof, &[death("atomic-revival", 2)]);
            let (a, j) = issue(&mut store, &h, &private, 210);
            let before = f.scan();
            store.failure = Some(failure);
            assert!(
                complete(&mut store, a, &j, 3, code).is_err(),
                "{code}/{failure:?}"
            );
            drop(store);
            let store = Store::open(&mut control, &f.path).unwrap();
            let recovered = journal::read(&store.db, j.artifact.record().context.batch)
                .unwrap()
                .unwrap();
            assert_eq!(recovered.artifact.record(), j.artifact.record());
            if failure == Failure::Commit {
                assert_eq!(recovered.status, journal::Status::Processed);
                assert_eq!(
                    store
                        .db
                        .query_row(
                            "SELECT server_version FROM entity_cursors WHERE kind=4 AND identity=?",
                            [key("atomic-revival")],
                            |r| r.get::<_, i64>(0)
                        )
                        .unwrap(),
                    if code == 4 { 0 } else { 3 }
                );
            } else {
                assert_eq!(recovered.status, journal::Status::OutcomeUnknown);
                assert_eq!(f.scan(), before, "{code}/{failure:?}");
            }
        }
    }
}

#[test]
fn detached_pin_revival_cannot_mount_without_its_original_death_and_exact_receipt() {
    for code in [2, 4] {
        for damage in [0, 1] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            app_scope(&mut store);
            drain(
                &mut store,
                &private,
                &proof,
                &[arrival(1, &pin("proof-revival", "", "V", 100))],
            );
            edit(&mut store, "proof-revival", 230);
            let h = drain(&mut store, &private, &proof, &[death("proof-revival", 2)]);
            let (a, j) = issue(&mut store, &h, &private, 210);
            complete(&mut store, a, &j, 3, code).unwrap();
            drop(store);
            let db = f.connection();
            if damage == 0 {
                for table in ["prepared_dependencies", "prepared_commits"] {
                    db.execute(
                        &format!("DELETE FROM {table} WHERE batch_uuid=?"),
                        [j.artifact.record().context.batch.as_bytes().as_slice()],
                    )
                    .unwrap();
                }
                db.execute(
                    "DELETE FROM prepared_batches WHERE batch_uuid=?",
                    [j.artifact.record().context.batch.as_bytes().as_slice()],
                )
                .unwrap();
            } else {
                let tag = phi_core::sync::prepared::EntityKey {
                    kind: Kind::Pin,
                    identity: key("proof-revival"),
                }
                .tag()
                .unwrap();
                db.execute(
                    "DELETE FROM unreadable_arrivals WHERE tag_hash=? AND server_version=2",
                    [tag],
                )
                .unwrap();
            }
            drop(db);
            let before = f.scan();
            assert!(
                Store::open(&mut control, &f.path).is_err(),
                "{code}/{damage}"
            );
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn an_actual_pin_death_after_a_rejected_live_edit_keeps_its_existing_claim() {
    for code in [2, 4] {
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
            &[arrival(1, &pin("edit-then-death", "", "V", 100))],
        );
        edit(&mut store, "edit-then-death", 230);
        let (a, j) = issue(&mut store, &h, &private, 210);
        complete(&mut store, a, &j, 2, code).unwrap();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = drain(&mut store, &private, &proof, &[death("edit-then-death", 3)]);
        assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND deleted_at_ms IS NOT NULL AND server_version=3 AND server_payload IS NULL AND reconciled_payload IS NULL AND pending_outbound IS NOT NULL FROM entity_cursors WHERE kind=4 AND identity=?",[key("edit-then-death")],|r|r.get::<_,bool>(0)).unwrap(), "{code}");
        let (a, j) = issue(&mut store, &h, &private, 225);
        assert_eq!(
            j.artifact.record().entries[0].snapshot.base_server_version,
            3
        );
        complete(&mut store, a, &j, 4, 1).unwrap();
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
