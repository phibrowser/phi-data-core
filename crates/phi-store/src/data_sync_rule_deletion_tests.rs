use super::*;

#[path = "data_sync_rule_delete_publish_tests.rs"]
mod outbound;
#[path = "data_sync_rule_transfer_tests.rs"]
mod transfers;

pub(super) fn change(store: &mut Store<'_, '_>, op: u8, command: rules::Request) {
    store
        .execute_at(
            store.token(),
            &Request {
                store: store.token.store,
                operation: OperationId::from_bytes([op; 16]),
                expected_revision: None,
                command: Command::EditRules(command),
            },
            date(),
        )
        .unwrap();
}
pub(super) fn row(store: &Store<'_, '_>, id: &str) -> LocalRuleId {
    LocalRuleId::new(
        store
            .db
            .query_row(
                "SELECT local_id FROM url_rules WHERE sync_uuid=?",
                [id.as_bytes()],
                |r| r.get(0),
            )
            .unwrap(),
    )
    .unwrap()
}
pub(super) fn tomb(id: &str, version: u64) -> Vec<u8> {
    let tag = EntityKey::from_payload(&rule(id, "incognito-space", "x.test", false, 100))
        .unwrap()
        .tag()
        .unwrap();
    entity(&tag, version, true, &[])
}

#[test]
fn remote_rule_tombstone_deletes_clean_and_rank_only_rows_but_yields_to_content() {
    for mode in 0..3 {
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
                b"live",
                false,
                &[
                    arrival(1, &rule("rule-a", "incognito-space", "a.test", false, 100)),
                    arrival(1, &rule("rule-b", "incognito-space", "b.test", false, 100)),
                ],
            ),
        )
        .unwrap();
        let local = row(&store, "rule-a");
        if mode != 0 {
            change(
                &mut store,
                234,
                rules::Request {
                    edits: vec![rules::Edit {
                        id: local.clone(),
                        content: (mode == 2).then(|| Content {
                            host: "changed.test".into(),
                            path: Some("/".into()),
                            ask: true,
                        }),
                        target: None,
                        index: (mode == 1).then_some(1),
                    }],
                    ..Default::default()
                },
            );
        }
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"deleted", false, &[tomb("rule-a", 2)]),
        )
        .unwrap();
        assert_eq!(count(&store), if mode == 2 { 2 } else { 1 }, "mode {mode}");
        type Cursor = (
            i64,
            Option<String>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            Option<i64>,
        );
        let (version,claim,server,base,deleted):Cursor=store.db.query_row("SELECT server_version,local_claim,server_payload,reconciled_payload,deleted_at_ms FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap();
        assert_eq!(version, 2);
        assert_eq!(server, None);
        assert_eq!(
            claim,
            if mode == 2 {
                Some(local.as_str().into())
            } else {
                None
            }
        );
        assert_eq!(base.is_some(), mode == 2);
        assert_eq!(deleted.is_none(), mode == 2);
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM unmatched_tombstones", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        if mode == 2 {
            assert!(
                store
                    .db
                    .query_row(
                        "SELECT pending_local_edit FROM url_rules WHERE local_id=?",
                        [local.as_str()],
                        |r| r.get::<_, bool>(0)
                    )
                    .unwrap()
            );
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(count(&store), if mode == 2 { 2 } else { 1 });
    }
}

#[test]
fn newer_rule_content_cancels_local_deletion_but_rank_does_not() {
    for mode in 0..3 {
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
                b"live",
                false,
                &[arrival(
                    1,
                    &rule("rule-a", "incognito-space", "a.test", false, 100),
                )],
            ),
        )
        .unwrap();
        let local = row(&store, "rule-a");
        change(
            &mut store,
            234,
            rules::Request {
                deletes: vec![local.clone()],
                ..Default::default()
            },
        );
        let stamp: i64 = store
            .db
            .query_row(
                "SELECT delete_decided_at FROM url_rules WHERE local_id=?",
                [local.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        let mut payload = PhiEntity::decode(&rule(
            "rule-a",
            "incognito-space",
            "a.test",
            mode == 2,
            if mode == 2 { stamp + 1 } else { 100 },
        ))
        .unwrap();
        if mode == 1 {
            let Some(EntityKind::UrlRule(r)) = &mut payload.kind else {
                panic!()
            };
            r.rank = Some(SettingValue::string("M", stamp + 1));
        }
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"after-delete", false, &[arrival(2, &payload.encode())]),
        )
        .unwrap();
        assert_eq!(count(&store), i64::from(mode == 2), "mode {mode}");
        let (version, pending, claim): (i64, bool, Option<String>) = store
            .db
            .query_row(
                "SELECT server_version,pending_delete,local_claim FROM entity_cursors WHERE kind=5",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(version, 2);
        assert_eq!(pending, mode != 2);
        assert_eq!(
            claim,
            if mode == 2 {
                Some(local.as_str().into())
            } else {
                None
            }
        );
        assert_eq!(row(&store, "rule-a"), local);
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(count(&store), i64::from(mode == 2));
    }
}

#[test]
fn unmatched_rule_deletion_is_identified_by_later_old_live_evidence_without_resurrection() {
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
        &page(b"unmatched", false, &[tomb("rule-a", 2)]),
    )
    .unwrap();
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM unmatched_tombstones", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    let old = arrival(1, &rule("rule-a", "incognito-space", "a.test", false, 100));
    finish(
        &mut store,
        &h,
        &private,
        &page(b"identified", false, std::slice::from_ref(&old)),
    )
    .unwrap();
    assert_eq!(count(&store), 0);
    let saved: (i64, i64) = store
        .db
        .query_row(
            "SELECT server_version,deleted_at_ms FROM entity_cursors WHERE kind=5",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(saved.0, 2);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM unmatched_tombstones", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"repeated",
            false,
            &[old, tomb("rule-a", 2), tomb("rule-a", 1)],
        ),
    )
    .unwrap();
    assert_eq!(count(&store), 0);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT server_version,deleted_at_ms FROM entity_cursors WHERE kind=5",
                [],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            )
            .unwrap(),
        saved
    );
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"new-live",
            false,
            &[arrival(
                3,
                &rule("rule-a", "incognito-space", "new.test", true, 300),
            )],
        ),
    )
    .unwrap();
    assert_eq!(count(&store), 1);
    assert!(store.db.query_row("SELECT deleted_at_ms IS NULL AND server_version=3 FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn yielded_rule_tombstone_is_a_real_update_base_for_the_next_exact_publication() {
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
            b"live",
            false,
            &[arrival(
                1,
                &rule("rule-a", "incognito-space", "a.test", false, 100),
            )],
        ),
    )
    .unwrap();
    let local = row(&store, "rule-a");
    publication::edit(&mut store, &local);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"yield", false, &[tomb("rule-a", 2)]),
    )
    .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = publication::drain(&mut store, &private, &proof);
    let (attempt, j) = publication::issue(&mut store, &h, &private, 220);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.base_server_version,
        2
    );
    assert!(
        j.artifact.record().entries[0]
            .snapshot
            .base_server_id
            .is_some()
    );
    publication::complete(&mut store, attempt, &j, 3).unwrap();
    assert!(
        store
            .db
            .query_row(
                "SELECT pending_local_edit=0 AND host='later.test' FROM url_rules WHERE local_id=?",
                [local.as_str()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_tombstone_waits_for_unknown_upload_and_keeps_exact_retry_after_restart() {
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
            b"live",
            false,
            &[arrival(
                1,
                &rule("rule-a", "incognito-space", "a.test", false, 100),
            )],
        ),
    )
    .unwrap();
    let local = row(&store, "rule-a");
    publication::edit(&mut store, &local);
    let h = publication::drain(&mut store, &private, &proof);
    let (attempt, j) = publication::issue(&mut store, &h, &private, 220);
    let exact = attempt.body().to_vec();
    store.fail_sync_commit(attempt).unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"unknown-delete", false, &[tomb("rule-a", 3)]),
    )
    .unwrap();
    assert_eq!(count(&store), 1);
    assert!(
        store
            .db
            .query_row(
                "SELECT pending_tombstone AND server_version=1 FROM entity_cursors WHERE kind=5",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = publication::drain(&mut store, &private, &proof);
    let (attempt, retry) = publication::issue(&mut store, &h, &private, 222);
    assert_eq!(attempt.body(), exact);
    assert_eq!(retry.artifact.record(), j.artifact.record());
    publication::complete(&mut store, attempt, &retry, 2).unwrap();
    let h = publication::drain(&mut store, &private, &proof);
    let _ = h;
    assert_eq!(count(&store), 0);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_remote_deletion_and_evidence_share_each_transaction_failure_boundary() {
    for failure in (0..7).map(Failure::SyncRule).chain([
        Failure::SyncPage(0),
        Failure::SyncPage(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ]) {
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
                b"live",
                false,
                &[arrival(
                    1,
                    &rule("rule-a", "incognito-space", "a.test", false, 100),
                )],
            ),
        )
        .unwrap();
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            finish(
                &mut store,
                &h,
                &private,
                &page(b"deleted", false, &[tomb("rule-a", 2)])
            )
            .is_err(),
            "{failure:?}"
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        if failure == Failure::Commit {
            assert_eq!(count(&store), 0);
            assert!(
                store
                    .db
                    .query_row(
                        "SELECT marker=CAST('deleted' AS BLOB) FROM sync_state",
                        [],
                        |r| r.get::<_, bool>(0)
                    )
                    .unwrap()
            );
        } else {
            assert_eq!(count(&store), 1);
            assert_eq!(f.scan(), before, "{failure:?}");
        }
    }
}

#[test]
fn rule_tombstone_parks_unmapped_local_intent_and_resumes_after_a_real_target_edit() {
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
            b"live",
            false,
            &[arrival(
                1,
                &rule("rule-a", "incognito-space", "a.test", false, 100),
            )],
        ),
    )
    .unwrap();
    let local = row(&store, "rule-a");
    change(
        &mut store,
        234,
        rules::Request {
            edits: vec![rules::Edit {
                id: local.clone(),
                content: None,
                target: Some(Target::Kiosk),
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
        &page(b"parked", false, &[tomb("rule-a", 2)]),
    )
    .unwrap();
    assert_eq!(count(&store), 1);
    assert!(
        store
            .db
            .query_row(
                "SELECT pending_tombstone AND server_version=1 FROM entity_cursors WHERE kind=5",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    change(
        &mut store,
        235,
        rules::Request {
            edits: vec![rules::Edit {
                id: local.clone(),
                content: None,
                target: Some(Target::Incognito),
                index: None,
            }],
            ..Default::default()
        },
    );
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"resumed", false, &[])).unwrap();
    assert!(store.db.query_row("SELECT pending_tombstone=0 AND server_version=2 AND pending_outbound IS NOT NULL FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn same_page_rule_tombstones_follow_versions_and_quarantine_equal_version_contradictions() {
    for mode in 0..4 {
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
                b"live",
                false,
                &[arrival(
                    1,
                    &rule("rule-a", "incognito-space", "a.test", false, 100),
                )],
            ),
        )
        .unwrap();
        let live_version = if mode == 0 { 2 } else { 3 };
        let tomb_version = if mode == 1 { 2 } else { 3 };
        let mut items = vec![
            arrival(
                live_version,
                &rule("rule-a", "incognito-space", "new.test", true, 300),
            ),
            tomb("rule-a", tomb_version),
        ];
        if mode == 3 {
            items.reverse();
        }
        let h = begin(&mut store, &private, &proof);
        finish(&mut store, &h, &private, &page(b"ordered", false, &items)).unwrap();
        assert_eq!(count(&store), if mode == 0 { 0 } else { 1 });
        if mode >= 2 {
            assert!(
                store
                    .db
                    .query_row("SELECT host='a.test' FROM url_rules", [], |r| r
                        .get::<_, bool>(0))
                    .unwrap()
            );
            assert!(store.db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE reason=4 AND disposition=0)",[],|r|r.get::<_,bool>(0)).unwrap());
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"newer",
                false,
                &[arrival(
                    4,
                    &rule("rule-a", "incognito-space", "latest.test", false, 400),
                )],
            ),
        )
        .unwrap();
        assert_eq!(count(&store), 1);
        assert!(
            store
                .db
                .query_row("SELECT host='latest.test' FROM url_rules", [], |r| r
                    .get::<_, bool>(0))
                .unwrap()
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM unmatched_tombstones", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn terminal_rule_deletion_requires_its_exact_retained_server_association() {
    for field in [
        "server_id='different'",
        "server_version=3",
        "deleted_at_ms=-1",
    ] {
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
                b"live",
                false,
                &[arrival(
                    1,
                    &rule("rule-a", "incognito-space", "a.test", false, 100),
                )],
            ),
        )
        .unwrap();
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"deleted", false, &[tomb("rule-a", 2)]),
        )
        .unwrap();
        store
            .db
            .execute(
                &format!("UPDATE entity_cursors SET {field} WHERE kind=5"),
                [],
            )
            .unwrap();
        drop(store);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err());
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn previous_decoder_superseded_rule_evidence_can_identify_an_unmatched_tombstone() {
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
            b"previous-build",
            false,
            &[
                arrival(1, &rule("rule-a", "incognito-space", "a.test", false, 100)),
                tomb("rule-a", 2),
            ],
        ),
    )
    .unwrap();
    // The earlier development owner retained a superseded readable envelope
    // and an unmatched deletion, without admitting an identity or local row.
    store
        .db
        .execute("DELETE FROM entity_cursors WHERE kind=5", [])
        .unwrap();
    store.db.execute("UPDATE unreadable_arrivals SET build_discriminator='phi-sync-landing-v7',disposition=CASE WHEN reason=5 THEN 3 ELSE 2 END,resolved_by_version=CASE WHEN reason=5 THEN NULL ELSE 2 END",[]).unwrap();
    store.db.execute("INSERT INTO unmatched_tombstones(birthday,tag_hash,server_id,server_version,first_seen_ms,last_seen_ms,replay_generation) SELECT a.birthday,a.tag_hash,a.server_id,a.server_version,1000,1000,s.replay_generation FROM unreadable_arrivals a CROSS JOIN sync_state s WHERE a.reason=5",[]).unwrap();
    let original: Vec<u8> = store
        .db
        .query_row(
            "SELECT envelope FROM unreadable_arrivals WHERE server_version=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"current-build", false, &[]),
    )
    .unwrap();
    assert_eq!(count(&store), 0);
    assert!(store.db.query_row("SELECT server_version=2 AND local_claim IS NULL AND deleted_at_ms IS NOT NULL FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT envelope FROM unreadable_arrivals WHERE server_version=1",
                [],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        original
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM unmatched_tombstones", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_local_delete_cancellation_row_cursor_and_marker_recover_atomically() {
    for failure in (0..8).map(Failure::SyncRule).chain([
        Failure::SyncPage(0),
        Failure::SyncPage(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ]) {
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
                b"live",
                false,
                &[arrival(
                    1,
                    &rule("rule-a", "incognito-space", "a.test", false, 100),
                )],
            ),
        )
        .unwrap();
        let local = row(&store, "rule-a");
        change(
            &mut store,
            234,
            rules::Request {
                deletes: vec![local.clone()],
                ..Default::default()
            },
        );
        let stamp: i64 = store
            .db
            .query_row(
                "SELECT delete_decided_at FROM url_rules WHERE local_id=?",
                [local.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            finish(
                &mut store,
                &h,
                &private,
                &page(
                    b"restored",
                    false,
                    &[arrival(
                        2,
                        &rule("rule-a", "incognito-space", "a.test", true, stamp + 1)
                    )]
                )
            )
            .is_err(),
            "{failure:?}"
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(row(&store, "rule-a"), local);
        if failure == Failure::Commit {
            assert_eq!(count(&store), 1);
            assert!(
                store
                    .db
                    .query_row(
                        "SELECT marker=CAST('restored' AS BLOB) FROM sync_state",
                        [],
                        |r| r.get::<_, bool>(0)
                    )
                    .unwrap()
            );
        } else {
            assert_eq!(count(&store), 0);
            assert_eq!(f.scan(), before, "{failure:?}");
        }
    }
}

#[test]
fn rule_live_ack_at_retained_tombstone_version_cannot_authorize_a_contradiction() {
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
            b"live",
            false,
            &[arrival(
                1,
                &rule("rule-a", "incognito-space", "a.test", false, 100),
            )],
        ),
    )
    .unwrap();
    let local = row(&store, "rule-a");
    publication::edit(&mut store, &local);
    let h = publication::drain(&mut store, &private, &proof);
    let (attempt, j) = publication::issue(&mut store, &h, &private, 220);
    store.fail_sync_commit(attempt).unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"unknown-delete", false, &[tomb("rule-a", 3)]),
    )
    .unwrap();
    let h = publication::drain(&mut store, &private, &proof);
    let (attempt, retry) = publication::issue(&mut store, &h, &private, 222);
    let before = f.scan();
    assert_eq!(
        publication::complete(&mut store, attempt, &retry, 3),
        Err(Error::RecoveryRequired)
    );
    assert_eq!(f.scan(), before);
    assert_eq!(count(&store), 1);
    assert_eq!(
        journal::read(&store.db, j.artifact.record().context.batch)
            .unwrap()
            .unwrap()
            .status,
        journal::Status::OutcomeUnknown
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn late_first_live_rule_pull_promotes_unpublished_deletion_to_a_real_tombstone_intent() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let local = local(&mut store);
    let original = crate::data::rules::projection::project(&store.db, local.as_str())
        .unwrap()
        .unwrap()
        .encode();
    change(
        &mut store,
        234,
        rules::Request {
            deletes: vec![local.clone()],
            ..Default::default()
        },
    );
    assert!(store.db.query_row("SELECT deleted_before_publish AND pending_delete=0 AND deleted_at_ms IS NOT NULL FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
    let decision: i64 = store
        .db
        .query_row(
            "SELECT delete_decided_at FROM url_rules WHERE local_id=?",
            [local.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"late-first-live", false, &[arrival(1, &original)]),
    )
    .unwrap();
    assert_eq!(count(&store), 0);
    assert!(store.db.query_row("SELECT pending_delete AND deleted_before_publish=0 AND deleted_at_ms IS NULL AND server_version=1 AND server_id IS NOT NULL AND local_claim IS NULL FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT delete_decided_at FROM entity_cursors WHERE kind=5",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        decision
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
