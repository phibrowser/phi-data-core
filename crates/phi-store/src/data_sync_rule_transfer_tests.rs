use super::*;

fn twins(store: &mut Store<'_, '_>, private: &DevicePrivateKey, proof: &DeviceAuthorization) {
    let h = begin(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(
            b"twins",
            false,
            &[
                arrival(1, &rule("rule-a", "incognito-space", "a.test", false, 100)),
                arrival(1, &rule("rule-b", "incognito-space", "a.test", false, 100)),
            ],
        ),
    )
    .unwrap();
}

fn mapped_twins(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> LocalSpaceId {
    let (profile, name) = metadata_tests::mapped(store);
    let mut destination_rule =
        PhiEntity::decode(&rule("rule-b", "source-space", "a.test", false, 100)).unwrap();
    destination_rule.unknown = vec![0xa0, 6, 9];
    let Some(EntityKind::UrlRule(r)) = &mut destination_rule.kind else {
        panic!()
    };
    r.unknown = vec![0x78, 8];
    r.ask.as_mut().unwrap().unknown = vec![0x78, 7];
    r.rank = Some(SettingValue::string("M", 99));
    let h = begin(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(
            b"mapped-twins",
            false,
            &[
                arrival(1, &metadata_tests::profile(&profile, &name, 100)),
                arrival(1, &space_payload("source-space", &profile)),
                arrival(1, &space_payload("destination-space", &profile)),
                arrival(1, &rule("rule-a", "source-space", "a.test", false, 100)),
                arrival(1, &destination_rule.encode()),
            ],
        ),
    )
    .unwrap();
    LocalSpaceId::new(store.db.query_row("SELECT local_ref_id FROM space_mappings WHERE global_uuid=CAST('destination-space' AS BLOB)", [], |r| r.get(0)).unwrap()).unwrap()
}

#[test]
fn rule_alpha_transfer_resolves_physical_destination_and_preserves_target_rank_and_unknown_carrier()
{
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let destination = mapped_twins(&mut store, &private, &proof);
    let target = row(&store, "rule-b");
    let rank = crate::data::rules::effective_rank(&store.db, target.as_str()).unwrap();
    let source = row(&store, "rule-a");
    change(
        &mut store,
        233,
        rules::Request {
            edits: vec![rules::Edit {
                id: source,
                content: Some(Content {
                    host: "edited.test".into(),
                    path: Some("/".into()),
                    ask: true,
                }),
                target: Some(Target::Space(destination.clone())),
                index: None,
            }],
            ..Default::default()
        },
    );
    let stamps:(i64,i64)=store.db.query_row("SELECT content_stamp,target_stamp FROM url_rules WHERE sync_uuid=CAST('rule-a' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"mapped-alpha", false, &[tomb("rule-a", 2)]),
    )
    .unwrap();
    assert_eq!(count(&store), 1);
    assert!(store.db.query_row("SELECT host='edited.test' AND space_id=? AND content_stamp=? AND target_stamp=? AND pending_local_edit=1 FROM url_rules",params![destination.as_str(),stamps.0,stamps.1],|r|r.get::<_,bool>(0)).unwrap());
    assert_eq!(
        crate::data::rules::effective_rank(&store.db, target.as_str()).unwrap(),
        rank
    );
    let outgoing = crate::data::rules::projection::project(&store.db, target.as_str())
        .unwrap()
        .unwrap();
    assert_eq!(outgoing.unknown, vec![0xa0, 6, 9]);
    let Some(EntityKind::UrlRule(r)) = outgoing.kind else {
        panic!()
    };
    assert_eq!(r.rule_uuid, "rule-b");
    assert_eq!(r.unknown, vec![0x78, 8]);
    assert_eq!(r.ask.unwrap().unknown, vec![0x78, 7]);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

fn edit_source(store: &mut Store<'_, '_>) -> i64 {
    let local = row(store, "rule-a");
    change(
        store,
        234,
        rules::Request {
            edits: vec![rules::Edit {
                id: local,
                content: Some(Content {
                    host: "edited.test".into(),
                    path: Some("/".into()),
                    ask: true,
                }),
                target: None,
                index: None,
            }],
            ..Default::default()
        },
    );
    store
        .db
        .query_row(
            "SELECT content_stamp FROM url_rules WHERE sync_uuid=CAST('rule-a' AS BLOB)",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
fn rule_alpha_transfer_moves_frozen_local_edit_before_deleting_source_and_observes_same_page_target_update()
 {
    for newer_target in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        twins(&mut store, &private, &proof);
        let target = row(&store, "rule-b");
        let stamp = edit_source(&mut store);
        let mut entries = vec![tomb("rule-a", 2)];
        if newer_target {
            entries.push(arrival(
                3,
                &rule("rule-b", "incognito-space", "newer.test", false, stamp + 1),
            ));
        }
        let h = begin(&mut store, &private, &proof);
        finish(&mut store, &h, &private, &page(b"alpha", false, &entries)).unwrap();
        assert_eq!(count(&store), 1, "newer target {newer_target}");
        assert_eq!(row(&store, "rule-b"), target);
        let (host, actual_stamp, pending): (String, i64, bool) = store
            .db
            .query_row(
                "SELECT host,content_stamp,pending_local_edit FROM url_rules",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            (host.as_str(), actual_stamp, pending),
            if newer_target {
                ("newer.test", stamp + 1, false)
            } else {
                ("edited.test", stamp, true)
            }
        );
        assert!(store.db.query_row("SELECT pending_tombstone=0 AND deleted_at_ms IS NOT NULL AND local_claim IS NULL AND server_version=2 FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn rule_beta_transfer_keeps_the_original_soft_delete_and_both_old_baselines() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    twins(&mut store, &private, &proof);
    store.commit_lifecycle(|db| {
        db.execute("UPDATE entity_cursors SET server_provenance=1,reconciled_provenance=2 WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",[])?;
        Ok(())
    }).unwrap();
    let local = row(&store, "rule-a");
    change(
        &mut store,
        234,
        rules::Request {
            deletes: vec![local.clone()],
            ..Default::default()
        },
    );
    let (decision,revision,date):(i64,i64,Vec<u8>)=store.db.query_row("SELECT delete_decided_at,revision,deleted_at FROM url_rules WHERE sync_uuid=CAST('rule-a' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    let old:(Vec<u8>,Vec<u8>)=store.db.query_row("SELECT server_payload,reconciled_payload FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"beta",
            false,
            &[arrival(
                2,
                &rule(
                    "rule-a",
                    "incognito-space",
                    "remote-edit.test",
                    true,
                    decision + 1,
                ),
            )],
        ),
    )
    .unwrap();
    assert_eq!(count(&store), 1);
    assert_eq!(row(&store, "rule-a"), local);
    assert_eq!(store.db.query_row("SELECT delete_decided_at,revision,deleted_at FROM url_rules WHERE sync_uuid=CAST('rule-a' AS BLOB)",[],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,Vec<u8>>(2)?))).unwrap(),(decision,revision,date));
    assert_eq!(store.db.query_row("SELECT server_payload,reconciled_payload FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",[],|r|Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,Vec<u8>>(1)?))).unwrap(),old);
    assert!(store.db.query_row("SELECT server_provenance=1 AND reconciled_provenance=2 FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    assert!(store.db.query_row("SELECT host='remote-edit.test' AND ask=1 AND content_stamp=? AND pending_local_edit=1 FROM url_rules WHERE sync_uuid=CAST('rule-b' AS BLOB)",[decision+1],|r|r.get::<_,bool>(0)).unwrap());
    assert!(store.db.query_row("SELECT pending_delete=1 AND delete_decided_at=? AND pending_inbound IS NULL FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",[decision],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"beta-next-round", false, &[]),
    )
    .unwrap();
    assert_eq!(count(&store), 1);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_alpha_transfer_parks_for_a_busy_partner_and_resumes_only_after_its_actual_ack() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    twins(&mut store, &private, &proof);
    edit_source(&mut store);
    let target = row(&store, "rule-b");
    change(
        &mut store,
        233,
        rules::Request {
            edits: vec![rules::Edit {
                id: target.clone(),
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
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"busy-alpha", false, &[tomb("rule-a", 2)]),
    )
    .unwrap();
    assert_eq!(count(&store), 2);
    assert!(store.db.query_row("SELECT pending_tombstone=1 AND server_version=1 FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    let h = publication::drain(&mut store, &private, &proof);
    let (attempt, j) = publication::issue(&mut store, &h, &private, 220);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.key.identity,
        b"rule-b"
    );
    let exact = attempt.body().to_vec();
    store.fail_sync_commit(attempt).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = publication::drain(&mut store, &private, &proof);
    assert_eq!(count(&store), 2);
    let (attempt, retry) = publication::issue(&mut store, &h, &private, 223);
    assert_eq!(attempt.body(), exact);
    publication::complete(&mut store, attempt, &retry, 2).unwrap();
    publication::drain(&mut store, &private, &proof);
    assert_eq!(count(&store), 1);
    assert!(store.db.query_row("SELECT host='a.test' AND ask=1 AND pending_local_edit=0 FROM url_rules WHERE local_id=?",[target.as_str()],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_alpha_transfer_defers_if_the_target_same_page_update_cannot_land() {
    for unreadable in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        twins(&mut store, &private, &proof);
        let stamp = edit_source(&mut store);
        let blocked = if unreadable {
            entity(
                &EntityKey::from_payload(&rule("rule-b", "incognito-space", "a.test", false, 100))
                    .unwrap()
                    .tag()
                    .unwrap(),
                2,
                false,
                b"unreadable",
            )
        } else {
            arrival(
                2,
                &rule("rule-b", "unmapped-space", "a.test", false, stamp + 1),
            )
        };
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"held-target", false, &[tomb("rule-a", 3), blocked]),
        )
        .unwrap();
        assert_eq!(count(&store), 2);
        assert!(store.db.query_row("SELECT pending_tombstone=1 FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
        assert!(store.db.query_row("SELECT host='a.test' AND pending_local_edit=0 FROM url_rules WHERE sync_uuid=CAST('rule-b' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"resolved-target",
                false,
                &[arrival(
                    3,
                    &rule("rule-b", "incognito-space", "a.test", false, 100),
                )],
            ),
        )
        .unwrap();
        // The parked target was not quiescent before this page. Do not add it
        // retrospectively just because its new data landed successfully.
        assert_eq!(count(&store), 2);
        let h = begin(&mut store, &private, &proof);
        finish(&mut store, &h, &private, &page(b"next-prepass", false, &[])).unwrap();
        assert_eq!(count(&store), 1);
        assert!(
            store
                .db
                .query_row(
                    "SELECT host='edited.test' AND content_stamp=? FROM url_rules",
                    [stamp],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap()
        );
    }
}

#[test]
fn rule_transfer_target_source_cursors_and_marker_commit_or_reopen_together() {
    for beta in [false, true] {
        for fault in 0..5 {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            twins(&mut store, &private, &proof);
            let entries = if beta {
                let source = row(&store, "rule-a");
                change(
                    &mut store,
                    234,
                    rules::Request {
                        deletes: vec![source],
                        ..Default::default()
                    },
                );
                let decision:i64=store.db.query_row("SELECT delete_decided_at FROM url_rules WHERE sync_uuid=CAST('rule-a' AS BLOB)",[],|r|r.get(0)).unwrap();
                vec![arrival(
                    2,
                    &rule(
                        "rule-a",
                        "incognito-space",
                        "remote-edit.test",
                        true,
                        decision + 1,
                    ),
                )]
            } else {
                edit_source(&mut store);
                vec![tomb("rule-a", 2)]
            };
            // Trigger failures cover the content write itself and a later
            // source transition after that target write has already executed.
            match fault {
                0=>store.db.execute_batch("CREATE TEMP TRIGGER transfer_fault BEFORE UPDATE OF host ON url_rules WHEN old.sync_uuid=CAST('rule-b' AS BLOB) BEGIN SELECT RAISE(ABORT,'transfer target fault'); END").unwrap(),
                1 if !beta=>store.db.execute_batch("CREATE TEMP TRIGGER transfer_fault BEFORE DELETE ON url_rules WHEN old.sync_uuid=CAST('rule-a' AS BLOB) BEGIN SELECT RAISE(ABORT,'transfer source fault'); END").unwrap(),
                1=>store.db.execute_batch("CREATE TEMP TRIGGER transfer_fault BEFORE UPDATE ON entity_cursors WHEN old.kind=5 AND old.identity=CAST('rule-a' AS BLOB) AND EXISTS(SELECT 1 FROM url_rules WHERE sync_uuid=CAST('rule-b' AS BLOB) AND host='remote-edit.test') BEGIN SELECT RAISE(ABORT,'transfer source fault'); END").unwrap(),
                2=>store.failure=Some(Failure::Row),
                3=>store.failure=Some(Failure::Sequence),
                4=>store.failure=Some(Failure::Commit),
                _=>unreachable!(),
            }
            let h = begin(&mut store, &private, &proof);
            let before = f.scan();
            assert!(
                finish(
                    &mut store,
                    &h,
                    &private,
                    &page(b"transfer-atomic", false, &entries)
                )
                .is_err(),
                "beta {beta}, fault {fault}"
            );
            drop(store);
            let store = Store::open(&mut control, &f.path).unwrap();
            if fault == 4 {
                assert_eq!(count(&store), 1);
                assert!(
                    store
                        .db
                        .query_row(
                            "SELECT marker=CAST('transfer-atomic' AS BLOB) FROM sync_state",
                            [],
                            |r| r.get::<_, bool>(0)
                        )
                        .unwrap()
                );
                assert!(store.db.query_row("SELECT pending_local_edit=1 AND host=? FROM url_rules WHERE sync_uuid=CAST('rule-b' AS BLOB)",[if beta {"remote-edit.test"} else {"edited.test"}],|r|r.get::<_,bool>(0)).unwrap());
            } else {
                assert_eq!(f.scan(), before, "beta {beta}, fault {fault}");
            }
        }
    }
}

#[test]
fn rule_beta_transfer_keeps_both_baselines_while_the_original_delete_request_is_unknown() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    twins(&mut store, &private, &proof);
    let source = row(&store, "rule-a");
    change(
        &mut store,
        234,
        rules::Request {
            deletes: vec![source],
            ..Default::default()
        },
    );
    let old:(Vec<u8>,Vec<u8>)=store.db.query_row("SELECT server_payload,reconciled_payload FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
    let decision: i64 = store
        .db
        .query_row(
            "SELECT delete_decided_at FROM url_rules WHERE sync_uuid=CAST('rule-a' AS BLOB)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let h = publication::drain(&mut store, &private, &proof);
    let (attempt, j) = publication::issue(&mut store, &h, &private, 220);
    assert!(j.artifact.record().entries[0].snapshot.deleted);
    let exact = attempt.body().to_vec();
    store.fail_sync_commit(attempt).unwrap();
    let h = begin(&mut store, &private, &proof);
    let incoming = rule(
        "rule-a",
        "incognito-space",
        "remote-edit.test",
        true,
        decision + 1,
    );
    finish(
        &mut store,
        &h,
        &private,
        &page(b"beta-unknown", false, &[arrival(3, &incoming)]),
    )
    .unwrap();
    assert_eq!(store.db.query_row("SELECT server_payload,reconciled_payload FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",[],|r|Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,Vec<u8>>(1)?))).unwrap(),old);
    assert_eq!(store.db.query_row("SELECT pending_inbound FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",[],|r|r.get::<_,Vec<u8>>(0)).unwrap(),incoming);
    assert!(store.db.query_row("SELECT host='a.test' AND pending_local_edit=0 FROM url_rules WHERE sync_uuid=CAST('rule-b' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = publication::drain(&mut store, &private, &proof);
    let (attempt, retry) = publication::issue(&mut store, &h, &private, 223);
    assert_eq!(attempt.body(), exact);
    publication::complete(&mut store, attempt, &retry, 2).unwrap();
    publication::drain(&mut store, &private, &proof);
    assert_eq!(count(&store), 1);
    assert_eq!(store.db.query_row("SELECT server_payload,reconciled_payload FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",[],|r|Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,Vec<u8>>(1)?))).unwrap(),old);
    assert!(store.db.query_row("SELECT pending_inbound IS NULL AND pending_delete=1 AND server_version=3 FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    assert!(store.db.query_row("SELECT host='remote-edit.test' AND content_stamp=? FROM url_rules WHERE sync_uuid=CAST('rule-b' AS BLOB)",[decision+1],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_alpha_fan_in_compares_the_actual_target_after_each_transfer() {
    for reversed in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = begin(&mut store, &private, &proof);
        let arrivals = ["rule-a", "rule-b", "rule-c"]
            .map(|id| arrival(1, &rule(id, "incognito-space", "a.test", false, 100)));
        finish(&mut store, &h, &private, &page(b"triple", false, &arrivals)).unwrap();
        // The later-executed source has the older stamp; a comparison only
        // against the original target snapshot would incorrectly overwrite A.
        let source = row(&store, "rule-c");
        change(
            &mut store,
            233,
            rules::Request {
                edits: vec![rules::Edit {
                    id: source,
                    content: Some(Content {
                        host: "older-c.test".into(),
                        path: Some("/".into()),
                        ask: false,
                    }),
                    target: None,
                    index: None,
                }],
                ..Default::default()
            },
        );
        let stamp = edit_source(&mut store);
        let mut entries = vec![tomb("rule-a", 2), tomb("rule-c", 2)];
        if reversed {
            entries.reverse();
        }
        let h = begin(&mut store, &private, &proof);
        finish(&mut store, &h, &private, &page(b"fan-in", false, &entries)).unwrap();
        assert_eq!(count(&store), 1);
        assert!(store.db.query_row("SELECT sync_uuid=CAST('rule-b' AS BLOB) AND host='edited.test' AND content_stamp=? AND pending_local_edit=1 FROM url_rules",[stamp],|r|r.get::<_,bool>(0)).unwrap());
        assert_eq!(store.db.query_row("SELECT count(*) FROM entity_cursors WHERE kind=5 AND deleted_at_ms IS NOT NULL AND pending_tombstone=0",[],|r|r.get::<_,i64>(0)).unwrap(),2);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn rule_transfer_boundary_alpha_checks_captured_local_dates_separately_from_logical_stamps() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    twins(&mut store, &private, &proof);
    store.control.set_measurement(1000, 1_000_000).unwrap();
    let source = row(&store, "rule-a");
    store
        .execute_at(
            store.token(),
            &Request {
                store: store.token.store,
                operation: OperationId::from_bytes([234; 16]),
                expected_revision: None,
                command: Command::EditRules(rules::Request {
                    edits: vec![rules::Edit {
                        id: source,
                        content: Some(Content {
                            host: "corrected.test".into(),
                            path: Some("/".into()),
                            ask: true,
                        }),
                        target: None,
                        index: None,
                    }],
                    ..Default::default()
                }),
            },
            LocalTimestamp::from_unix_milliseconds(1_000_000),
        )
        .unwrap();
    let stamp: i64 = store
        .db
        .query_row(
            "SELECT content_stamp FROM url_rules WHERE sync_uuid=CAST('rule-a' AS BLOB)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(stamp < 1_000_000);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"corrected-alpha", false, &[tomb("rule-a", 2)]),
    )
    .unwrap();
    assert_eq!(count(&store), 1);
    assert!(
        store
            .db
            .query_row(
                "SELECT host='corrected.test' AND content_stamp=? FROM url_rules",
                [stamp],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_transfer_boundary_beta_parks_after_invalid_detached_the_old_server_baseline() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    twins(&mut store, &private, &proof);
    let source = row(&store, "rule-a");
    edit_source(&mut store);
    let h = publication::drain(&mut store, &private, &proof);
    let (attempt, j) = publication::issue(&mut store, &h, &private, 220);
    let response = publication::response_code(&j, 0, 4);
    store
        .finish_sync_commit(
            attempt,
            HttpResponse {
                headers: &[],
                received: ReceivedAt {
                    wall_ms: 1000,
                    monotonic_ms: store.sync_session.observed_time(),
                },
                status: 200,
                body: &response,
            },
        )
        .unwrap();
    assert!(store.db.query_row("SELECT server_payload IS NULL AND reconciled_payload IS NOT NULL FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    change(
        &mut store,
        233,
        rules::Request {
            deletes: vec![source],
            ..Default::default()
        },
    );
    let decision: i64 = store
        .db
        .query_row(
            "SELECT delete_decided_at FROM url_rules WHERE sync_uuid=CAST('rule-a' AS BLOB)",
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
            b"detached-beta",
            false,
            &[
                arrival(
                    3,
                    &rule(
                        "rule-a",
                        "incognito-space",
                        "new-source.test",
                        true,
                        decision + 1,
                    ),
                ),
                arrival(3, &rule("rule-b", "unmapped-space", "a.test", false, 100)),
            ],
        ),
    )
    .unwrap();
    assert!(store.db.query_row("SELECT server_payload IS NULL AND reconciled_payload IS NOT NULL AND pending_inbound IS NOT NULL AND server_version=3 FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    for damage in [
        "UPDATE entity_cursors SET server_version=4 WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",
        "UPDATE entity_cursors SET delete_decided_at=delete_decided_at+1 WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",
        "DELETE FROM unreadable_arrivals WHERE tag_hash=(SELECT tag_hash FROM unreadable_arrivals WHERE server_id=(SELECT server_id FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)) LIMIT 1) AND server_version=3",
    ] {
        store.db.execute_batch("SAVEPOINT corrupt_beta").unwrap();
        store.db.execute_batch(damage).unwrap();
        assert!(sync::validate(&store.db).is_err(), "{damage}");
        store
            .db
            .execute_batch("ROLLBACK TO corrupt_beta; RELEASE corrupt_beta")
            .unwrap();
    }
    sync::validate(&store.db).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"target-resolved",
            false,
            &[arrival(
                4,
                &rule("rule-b", "incognito-space", "a.test", false, 100),
            )],
        ),
    )
    .unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"beta-applied", false, &[])).unwrap();
    assert_eq!(count(&store), 1);
    assert!(store.db.query_row("SELECT host='new-source.test' AND content_stamp=? FROM url_rules WHERE sync_uuid=CAST('rule-b' AS BLOB)",[decision+1],|r|r.get::<_,bool>(0)).unwrap());
    assert!(store.db.query_row("SELECT pending_inbound IS NULL AND pending_delete=1 FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
