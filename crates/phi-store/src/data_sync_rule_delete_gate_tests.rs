use super::*;

#[test]
fn rule_delete_gate_clearing_is_atomic_and_reopens_with_the_original_decision() {
    for fault in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let local = delete_remote(&mut store, &private, &proof);
        let decision: i64 = store
            .db
            .query_row("SELECT delete_decided_at FROM url_rules", [], |r| r.get(0))
            .unwrap();
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"unmapped",
                false,
                &[arrival(
                    2,
                    &rule(
                        "rule-a",
                        "unmapped-space",
                        "unmapped.test",
                        true,
                        decision + 1,
                    ),
                )],
            ),
        )
        .unwrap();
        let h = publication::drain(&mut store, &private, &proof);
        let Preparation::Ready(p) = store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([220; 16]),
                &private,
            )
            .unwrap()
        else {
            panic!()
        };
        let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
        let settings = journal::read(&store.db, BatchId::from_bytes([220; 16]))
            .unwrap()
            .unwrap();
        assert_eq!(
            settings.artifact.record().entries[0].snapshot.key.kind,
            phi_core::projection::Kind::Settings
        );
        receipt(&mut store, a, &settings, 1, 1).unwrap();
        let before = f.scan();
        let original: (Vec<u8>, Vec<u8>, Vec<u8>) = store.db.query_row("SELECT server_payload,reconciled_payload,pending_inbound FROM entity_cursors WHERE kind=5",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        match fault {
            0 => store.db.execute_batch("CREATE TEMP TRIGGER clear_fault BEFORE UPDATE OF pending_inbound ON entity_cursors WHEN old.kind=5 AND old.pending_inbound IS NOT NULL AND new.pending_inbound IS NULL BEGIN SELECT RAISE(ABORT,'clear fault'); END").unwrap(),
            1 => store.failure = Some(Failure::Row),
            2 => store.failure = Some(Failure::Sequence),
            3 => store.failure = Some(Failure::Commit),
            _ => unreachable!(),
        }
        assert!(
            store
                .prepare_sync_next(
                    store.token(),
                    &h,
                    OperationId::from_bytes([221; 16]),
                    &private
                )
                .is_err(),
            "fault {fault}"
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if fault == 3 {
            assert!(store.db.query_row("SELECT pending_inbound IS NULL AND pending_owner_uuid IS NULL AND pending_delete=1 AND delete_decided_at=? FROM entity_cursors WHERE kind=5",[decision],|r|r.get::<_,bool>(0)).unwrap());
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT server_payload,reconciled_payload FROM entity_cursors WHERE kind=5",
                        [],
                        |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
                    )
                    .unwrap(),
                (original.0, original.1)
            );
        } else {
            assert_eq!(f.scan(), before, "fault {fault}");
        }
        assert!(
            journal::read(&store.db, BatchId::from_bytes([221; 16]))
                .unwrap()
                .is_none()
        );
        let proof = fresh(&mut store, &private);
        let h = publication::drain(&mut store, &private, &proof);
        let (a, j) = publication::issue(&mut store, &h, &private, 225);
        assert_eq!(
            j.artifact.record().entries[0].snapshot.base_server_version,
            2
        );
        assert!(j.artifact.record().entries[0].snapshot.deleted);
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT delete_decided_at FROM url_rules WHERE local_id=?",
                    [local.as_str()],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            decision
        );
        receipt(&mut store, a, &j, 3, 1).unwrap();
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn rule_delete_gate_requires_both_busy_partner_and_parked_input() {
    for parked in [false, true] {
        for busy in [false, true] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            let h = begin(&mut store, &private, &proof);
            finish(
                &mut store,
                &h,
                &private,
                &page(
                    b"gate-twins",
                    false,
                    &[
                        arrival(1, &rule("rule-a", "incognito-space", "a.test", false, 100)),
                        arrival(1, &rule("rule-b", "incognito-space", "a.test", false, 100)),
                    ],
                ),
            )
            .unwrap();
            let source = row(&store, "rule-a");
            let partner = row(&store, "rule-b");
            change(
                &mut store,
                234,
                rules::Request {
                    deletes: vec![source.clone()],
                    edits: if busy {
                        vec![rules::Edit {
                            id: partner,
                            content: Some(Content {
                                host: "a.test".into(),
                                path: Some("/".into()),
                                ask: true,
                            }),
                            target: None,
                            index: None,
                        }]
                    } else {
                        vec![]
                    },
                    ..Default::default()
                },
            );
            let capture: (i64, Vec<u8>) = store
                .db
                .query_row(
                    "SELECT delete_decided_at,deleted_at FROM url_rules WHERE local_id=?",
                    [source.as_str()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            if parked {
                let h = begin(&mut store, &private, &proof);
                finish(
                    &mut store,
                    &h,
                    &private,
                    &page(
                        b"owner-park",
                        false,
                        &[arrival(
                            2,
                            &rule(
                                "rule-a",
                                "unmapped-space",
                                "new-input.test",
                                true,
                                capture.0 + 1,
                            ),
                        )],
                    ),
                )
                .unwrap();
                assert!(store.db.query_row("SELECT pending_inbound IS NOT NULL AND pending_delete=1 FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
            }
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let proof = fresh(&mut store, &private);
            let h = publication::drain(&mut store, &private, &proof);
            let (attempt, j) = publication::issue(&mut store, &h, &private, 215);
            if parked && busy {
                assert!(
                    j.artifact
                        .record()
                        .entries
                        .iter()
                        .all(|e| e.snapshot.key.identity == b"rule-b" && !e.snapshot.deleted)
                );
                assert!(store.db.query_row("SELECT pending_inbound IS NOT NULL AND pending_delete=1 FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
                receipt(&mut store, attempt, &j, 2, 1).unwrap();
                let h = publication::drain(&mut store, &private, &proof);
                let (attempt, j) = publication::issue(&mut store, &h, &private, 225);
                assert!(
                    j.artifact
                        .record()
                        .entries
                        .iter()
                        .all(|e| e.snapshot.key.identity == b"rule-a" && e.snapshot.deleted)
                );
                receipt(&mut store, attempt, &j, 3, 1).unwrap();
            } else {
                assert!(
                    j.artifact
                        .record()
                        .entries
                        .iter()
                        .all(|e| e.snapshot.key.identity == b"rule-a" && e.snapshot.deleted),
                    "parked={parked}, busy={busy}"
                );
                assert_eq!(
                    store
                        .db
                        .query_row(
                            "SELECT delete_decided_at,deleted_at FROM url_rules WHERE local_id=?",
                            [source.as_str()],
                            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))
                        )
                        .unwrap(),
                    capture
                );
                receipt(&mut store, attempt, &j, 3, 1).unwrap();
            }
            assert!(
                !store
                    .db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM url_rules WHERE local_id=?)",
                        [source.as_str()],
                        |r| r.get::<_, bool>(0)
                    )
                    .unwrap()
            );
            if parked {
                assert!(store.db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE server_version=2 AND reason=3 AND disposition=10)",[],|r|r.get::<_,bool>(0)).unwrap());
            }
            drop(store);
            Store::open(&mut control, &f.path).unwrap();
        }
    }
}
