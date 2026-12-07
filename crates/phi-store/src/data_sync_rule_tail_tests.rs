use super::*;

fn duplicates(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    more: bool,
) -> sync::Handle {
    let h = begin(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(
            b"duplicates",
            more,
            &[
                arrival(1, &rule("rule-a", "incognito-space", "a.test", false, 100)),
                arrival(1, &rule("rule-b", "incognito-space", "a.test", true, 200)),
            ],
        ),
    )
    .unwrap();
    h
}

#[test]
fn rule_tail_records_pointers_during_replay_but_waits_until_a_later_page_to_collapse() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = duplicates(&mut store, &private, &proof, true);
    assert_eq!(count(&store), 2);
    assert!(store.db.query_row("SELECT merge_partner_uuid=CAST('rule-a' AS BLOB) FROM url_rules WHERE sync_uuid=CAST('rule-b' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    finish(
        &mut store,
        &h,
        &private,
        &page(b"replay-complete", false, &[]),
    )
    .unwrap();
    assert_eq!(
        count(&store),
        2,
        "the final replay page entered with a closed convergence gate"
    );
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"converged", false, &[])).unwrap();
    assert_eq!(count(&store), 1);
    assert!(store.db.query_row("SELECT ask=1 AND content_stamp=200 AND target_stamp=100 AND pending_local_edit=0 AND deleted_at IS NULL FROM url_rules WHERE sync_uuid=CAST('rule-a' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    assert!(store.db.query_row("SELECT merge_partner_uuid=CAST('rule-a' AS BLOB) AND deleted_at IS NOT NULL AND delete_decided_at>200 FROM url_rules WHERE sync_uuid=CAST('rule-b' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    assert!(store.db.query_row("SELECT pending_delete=1 AND local_claim IS NULL AND server_version=1 FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-b' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    let (original,pending):(Vec<u8>,Vec<u8>)=store.db.query_row("SELECT reconciled_payload,pending_outbound FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
    assert_eq!(
        original,
        rule("rule-a", "incognito-space", "a.test", false, 100)
    );
    let Some(EntityKind::UrlRule(r)) = PhiEntity::decode(&pending).unwrap().kind else {
        panic!()
    };
    assert!(wire::value(&r.ask).flag());
    assert_eq!(wire::value(&r.host).updated_at_ms, 200);
    assert_eq!(wire::value(&r.rank).updated_at_ms, 100);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_tail_content_delete_pointer_and_marker_share_all_failure_boundaries() {
    for fault in 0..5 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        duplicates(&mut store, &private, &proof, false);
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        match fault {
            0=>store.db.execute_batch("CREATE TEMP TRIGGER tail_fault BEFORE UPDATE OF host ON url_rules WHEN old.sync_uuid=CAST('rule-a' AS BLOB) BEGIN SELECT RAISE(ABORT,'content fault'); END").unwrap(),
            1=>store.db.execute_batch("CREATE TEMP TRIGGER tail_fault BEFORE UPDATE OF deleted_at ON url_rules WHEN old.sync_uuid=CAST('rule-b' AS BLOB) BEGIN SELECT RAISE(ABORT,'collapse fault'); END").unwrap(),
            2=>store.failure=Some(Failure::Row),
            3=>store.failure=Some(Failure::Sequence),
            4=>store.failure=Some(Failure::Commit),
            _=>unreachable!(),
        }
        assert!(
            finish(&mut store, &h, &private, &page(b"tail-atomic", false, &[])).is_err(),
            "fault {fault}"
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        if fault == 4 {
            assert_eq!(count(&store), 1);
            assert!(
                store
                    .db
                    .query_row(
                        "SELECT marker=CAST('tail-atomic' AS BLOB) FROM sync_state",
                        [],
                        |r| r.get::<_, bool>(0)
                    )
                    .unwrap()
            );
        } else {
            assert_eq!(f.scan(), before, "fault {fault}");
        }
    }
}

#[test]
fn rule_tail_excludes_zero_write_transfer_targets_until_the_next_capture() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    let entries = ["rule-a", "rule-b", "rule-c"]
        .map(|id| arrival(1, &rule(id, "incognito-space", "a.test", false, 100)));
    finish(&mut store, &h, &private, &page(b"three", false, &entries)).unwrap();
    let source = deletion::row(&store, "rule-a");
    deletion::change(
        &mut store,
        233,
        rules::Request {
            edits: vec![rules::Edit {
                id: source,
                content: Some(Content {
                    host: "a.test".into(),
                    path: Some("/".into()),
                    ask: true,
                }),
                target: None,
                index: None,
            }],
            ..Default::default()
        },
    );
    let stamp: i64 = store
        .db
        .query_row(
            "SELECT content_stamp FROM url_rules WHERE sync_uuid=CAST('rule-a' AS BLOB)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"zero-write-transfer",
            false,
            &[
                deletion::tomb("rule-a", 2),
                arrival(
                    2,
                    &rule("rule-b", "incognito-space", "a.test", false, stamp + 1),
                ),
            ],
        ),
    )
    .unwrap();
    assert_eq!(count(&store), 2);
    assert!(store.db.query_row("SELECT pending_local_edit=0 AND content_stamp=? FROM url_rules WHERE sync_uuid=CAST('rule-b' AS BLOB)",[stamp+1],|r|r.get::<_,bool>(0)).unwrap());
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"later-collapse", false, &[]),
    )
    .unwrap();
    assert_eq!(count(&store), 1);
    assert!(store.db.query_row("SELECT deleted_at IS NOT NULL AND merge_partner_uuid=CAST('rule-b' AS BLOB) FROM url_rules WHERE sync_uuid=CAST('rule-c' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_tail_uses_same_page_rebaseline_stamps_without_copying_source_unknowns_or_rank() {
    for moved in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        duplicates(&mut store, &private, &proof, false);
        let mut changed =
            PhiEntity::decode(&rule("rule-b", "incognito-space", "a.test", true, 300)).unwrap();
        changed.unknown = vec![0xa0, 6, 9];
        let Some(EntityKind::UrlRule(r)) = &mut changed.kind else {
            panic!()
        };
        r.unknown = vec![0x78, 8];
        r.ask.as_mut().unwrap().unknown = vec![0x78, 7];
        r.rank = Some(SettingValue::string(if moved { "M" } else { "F" }, 300));
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"rebased-collapse", false, &[arrival(2, &changed.encode())]),
        )
        .unwrap();
        assert_eq!(count(&store), 1);
        let a = deletion::row(&store, "rule-a");
        let projected = crate::data::rules::projection::project(&store.db, a.as_str())
            .unwrap()
            .unwrap();
        assert_eq!(projected.unknown, vec![0xa0, 6, 1]);
        let Some(EntityKind::UrlRule(r)) = projected.kind else {
            panic!()
        };
        assert_eq!(r.unknown, vec![0x78, 2]);
        assert_eq!(r.ask.as_ref().unwrap().unknown, vec![0x78, 5]);
        assert!(wire::value(&r.ask).flag());
        assert_eq!(wire::value(&r.host).updated_at_ms, 300);
        assert_eq!(wire::value(&r.rank).str(), "F");
        assert_eq!(wire::value(&r.rank).updated_at_ms, 100);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn rule_tail_old_signature_assignment_follows_singleton_clear_then_clears_on_a_later_page() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    let initial = ["rule-a", "rule-b", "rule-c"]
        .map(|id| arrival(1, &rule(id, "incognito-space", "a.test", false, 100)));
    finish(
        &mut store,
        &h,
        &private,
        &page(b"three-pointers", false, &initial),
    )
    .unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"signature-change",
            false,
            &[
                deletion::tomb("rule-a", 2),
                arrival(
                    2,
                    &rule("rule-b", "incognito-space", "changed.test", false, 300),
                ),
            ],
        ),
    )
    .unwrap();
    assert_eq!(count(&store), 2);
    assert!(store.db.query_row("SELECT merge_partner_uuid=CAST('rule-b' AS BLOB) FROM url_rules WHERE sync_uuid=CAST('rule-c' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    let b = deletion::row(&store, "rule-c");
    let before = crate::data::rules::projection::project(&store.db, b.as_str()).unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"singleton", false, &[])).unwrap();
    assert!(store.db.query_row("SELECT merge_partner_uuid IS NULL FROM url_rules WHERE sync_uuid=CAST('rule-c' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    assert_eq!(
        crate::data::rules::projection::project(&store.db, b.as_str()).unwrap(),
        before
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_tail_live_ack_clears_the_pointer_but_keeps_a_later_local_edit() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    duplicates(&mut store, &private, &proof, false);
    let b = deletion::row(&store, "rule-b");
    publication::edit(&mut store, &b);
    let h = publication::drain(&mut store, &private, &proof);
    let (attempt, j) = publication::issue(&mut store, &h, &private, 220);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.key.identity,
        b"rule-b"
    );
    deletion::change(
        &mut store,
        233,
        rules::Request {
            edits: vec![rules::Edit {
                id: b.clone(),
                content: Some(Content {
                    host: "latest.test".into(),
                    path: None,
                    ask: true,
                }),
                target: None,
                index: None,
            }],
            ..Default::default()
        },
    );
    assert!(
        store
            .db
            .query_row(
                "SELECT merge_partner_uuid=CAST('rule-a' AS BLOB) FROM url_rules WHERE local_id=?",
                [b.as_str()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    publication::complete(&mut store, attempt, &j, 2).unwrap();
    assert!(store.db.query_row("SELECT merge_partner_uuid IS NULL AND pending_local_edit=1 AND host='latest.test' FROM url_rules WHERE local_id=?",[b.as_str()],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_tail_exhausted_clock_defers_collapse_without_losing_a_valid_new_arrival() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    duplicates(&mut store, &private, &proof, false);
    store.control.observe(i64::MAX).unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"clock-full",
            false,
            &[arrival(
                1,
                &rule("rule-c", "incognito-space", "c.test", false, 300),
            )],
        ),
    )
    .unwrap();
    assert_eq!(count(&store), 3);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM url_rules WHERE delete_decided_at IS NOT NULL",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    assert!(
        store
            .db
            .query_row(
                "SELECT marker=CAST('clock-full' AS BLOB) FROM sync_state",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_tail_pointer_validation_keeps_native_opaque_names_but_refuses_invalid_or_aliased_hints() {
    for mode in 0..5 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        duplicates(&mut store, &private, &proof, false);
        if mode == 3 {
            let h = begin(&mut store, &private, &proof);
            finish(
                &mut store,
                &h,
                &private,
                &page(
                    b"unicode-name",
                    false,
                    &[arrival(
                        1,
                        &rule("caf\u{e9}", "incognito-space", "other.test", false, 100),
                    )],
                ),
            )
            .unwrap();
        }
        drop(store);
        let pointer = match mode {
            0 => b"rule-b".to_vec(),
            1 => vec![255],
            2 => b"UpperCase".to_vec(),
            3 => "cafe\u{301}".as_bytes().to_vec(),
            4 => vec![8; 16],
            _ => unreachable!(),
        };
        f.connection()
            .execute(
                "UPDATE url_rules SET merge_partner_uuid=? WHERE sync_uuid=CAST('rule-b' AS BLOB)",
                [&pointer],
            )
            .unwrap();
        let raw_before = std::fs::read(&f.path).unwrap();
        let before = (mode != 1).then(|| f.scan());
        let opened = Store::open(&mut control, &f.path);
        if mode == 4 {
            let store = opened.unwrap();
            assert_eq!(store.db.query_row("SELECT merge_partner_uuid FROM url_rules WHERE sync_uuid=CAST('rule-b' AS BLOB)",[],|r|r.get::<_,Vec<u8>>(0)).unwrap(),pointer);
        } else {
            assert!(opened.is_err(), "mode {mode}");
        }
        if let Some(before) = before {
            assert_eq!(f.scan(), before, "mode {mode}");
        } else {
            assert_eq!(std::fs::read(&f.path).unwrap(), raw_before);
        }
    }
}

#[test]
fn rule_tail_folded_source_transfers_to_its_changed_partner_after_real_ack_then_publishes_both_results()
 {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    duplicates(&mut store, &private, &proof, false);
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"collapsed", false, &[])).unwrap();
    let decision: i64 = store
        .db
        .query_row(
            "SELECT delete_decided_at FROM url_rules WHERE sync_uuid=CAST('rule-b' AS BLOB)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let target = deletion::row(&store, "rule-a");
    publication::edit(&mut store, &target);
    let stamp: i64 = store
        .db
        .query_row(
            "SELECT content_stamp FROM url_rules WHERE sync_uuid=CAST('rule-a' AS BLOB)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"peer-edit",
            false,
            &[arrival(
                2,
                &rule(
                    "rule-b",
                    "incognito-space",
                    "peer-edit.test",
                    true,
                    stamp + 1,
                ),
            )],
        ),
    )
    .unwrap();
    assert_eq!(count(&store), 1);
    assert!(store.db.query_row("SELECT pending_inbound IS NOT NULL AND pending_delete=1 FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-b' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    let h = publication::drain(&mut store, &private, &proof);
    let (attempt, j) = publication::issue(&mut store, &h, &private, 220);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.key.identity,
        b"rule-a"
    );
    assert!(!j.artifact.record().entries[0].snapshot.deleted);
    publication::complete(&mut store, attempt, &j, 2).unwrap();
    let h = publication::drain(&mut store, &private, &proof);
    assert_eq!(count(&store), 1);
    assert!(store.db.query_row("SELECT host='peer-edit.test' AND content_stamp=? AND pending_local_edit=1 FROM url_rules WHERE sync_uuid=CAST('rule-a' AS BLOB)",[stamp+1],|r|r.get::<_,bool>(0)).unwrap());
    assert!(store.db.query_row("SELECT delete_decided_at=? AND merge_partner_uuid=CAST('rule-a' AS BLOB) FROM url_rules WHERE sync_uuid=CAST('rule-b' AS BLOB)",[decision],|r|r.get::<_,bool>(0)).unwrap());
    let (attempt, j) = publication::issue(&mut store, &h, &private, 223);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.key.identity,
        b"rule-b"
    );
    assert!(j.artifact.record().entries[0].snapshot.deleted);
    publication::complete(&mut store, attempt, &j, 3).unwrap();
    let (attempt, j) = publication::issue(&mut store, &h, &private, 224);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.key.identity,
        b"rule-a"
    );
    assert!(!j.artifact.record().entries[0].snapshot.deleted);
    publication::complete(&mut store, attempt, &j, 3).unwrap();
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM url_rules", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert!(store.db.query_row("SELECT host='peer-edit.test' AND pending_local_edit=0 AND merge_partner_uuid IS NULL FROM url_rules",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_tail_equal_intent_cleanup_preserves_the_live_merge_hint() {
    use crate::data::sync::publish::{Block, Preparation};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    duplicates(&mut store, &private, &proof, false);
    // Native/imported dirty flags can outlive already equal account content.
    // They prevent the pre-pass from authorizing convergence on this drain.
    store
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE url_rules SET pending_local_edit=1,revision=?",
                [header(db)?.0 + 1],
            )?;
            Ok(())
        })
        .unwrap();
    let h = publication::drain(&mut store, &private, &proof);
    let mut completed = false;
    for op in 180..196 {
        match store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([op; 16]),
                &private,
            )
            .unwrap()
        {
            Preparation::Ready(prepared) => {
                let attempt = store
                    .issue_sync_commit(store.token(), prepared, &private)
                    .unwrap();
                let batch: Vec<u8> = store
                    .db
                    .query_row(
                        "SELECT batch_uuid FROM prepared_batches WHERE status=1",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                let j = journal::read(&store.db, BatchId::from_bytes(batch.try_into().unwrap()))
                    .unwrap()
                    .unwrap();
                assert_eq!(j.artifact.record().exact_request, attempt.body());
                assert!(
                    j.artifact
                        .record()
                        .entries
                        .iter()
                        .all(|e| e.snapshot.key.kind == phi_core::projection::Kind::Settings)
                );
                publication::complete(&mut store, attempt, &j, 1).unwrap();
            }
            Preparation::Blocked(Block::MetadataPending) => continue,
            Preparation::NoChange => {
                completed = true;
                break;
            }
            other => panic!("unexpected equal-intent result: {other:?}"),
        }
    }
    assert!(completed);
    assert_eq!(count(&store), 2);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM url_rules WHERE pending_local_edit<>0",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    assert!(store.db.query_row("SELECT merge_partner_uuid=CAST('rule-a' AS BLOB) FROM url_rules WHERE sync_uuid=CAST('rule-b' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
