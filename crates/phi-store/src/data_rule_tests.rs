use super::*;
use crate::values::RankValue;
use phi_core::rank::StoredRank;
use phi_core::{
    ids::{LocalRuleId, RuleUuid},
    rules::{self, Content, Target},
};

#[path = "data_rule_projection_tests.rs"]
mod projection_tests;

#[test]
fn cleanup_preserves_rule_identity_unknowns_deletion_intent_and_further_local_edits() {
    for deleted in [false, true] {
        let f = published_fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if deleted {
            let mut r = request(237, "unused");
            r.expected_revision = None;
            r.command = Command::EditRules(rules::Request {
                deletes: vec![LocalRuleId::new("rule-a".into()).unwrap()],
                ..Default::default()
            });
            store.execute_at(store.token(), &r, date()).unwrap();
        }
        let before: Vec<u8> = store
            .db
            .query_row(
                "SELECT sync_uuid FROM url_rules WHERE local_id='rule-a'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        crate::data::tests::cleanup_tests::prepare_confirmed(&mut store);
        let op = OperationId::from_bytes([233; 16]);
        store
            .stage_sync_cleanup(
                store.token(),
                op,
                OperationId::from_bytes([191; 16]),
                cleanup::Mode::Reconfigure,
            )
            .unwrap();
        cleanup_tests::quiesce(&mut store, op);
        store.retire_local_sync_metadata(store.token(), op).unwrap();
        let after: Vec<u8> = store
            .db
            .query_row(
                "SELECT sync_uuid FROM url_rules WHERE local_id='rule-a'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(after, before);
        let (server,version,outbound,unpublished):(Option<String>,i64,Option<Vec<u8>>,bool)=store.db.query_row("SELECT server_id,server_version,pending_outbound,deleted_before_publish FROM entity_cursors WHERE kind=5",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
        assert_eq!(server, None);
        assert_eq!(version, 0);
        assert_eq!(unpublished, deleted);
        if !deleted {
            let entity = wire::PhiEntity::decode(&outbound.unwrap()).unwrap();
            assert_eq!(entity.unknown, vec![0xa0, 6, 1]);
            let mut edit = request(238, "unused");
            edit.expected_revision = None;
            edit.command = Command::EditRules(rules::Request {
                edits: vec![rules::Edit {
                    id: local("rule-a"),
                    content: Some(Content {
                        host: "after-cleanup.test".into(),
                        path: Some("/".into()),
                        ask: true,
                    }),
                    target: None,
                    index: None,
                }],
                ..Default::default()
            });
            store.execute_at(store.token(), &edit, date()).unwrap();
            assert_eq!(pending(&store.db).unknown, vec![0xa0, 6, 1]);
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

fn fixture() -> Fixture {
    let fixture = Fixture::new();
    let db = fixture.connection();
    let date = TimestampValue(LocalTimestamp::from_unix_milliseconds(10));
    for (id, order, rank) in [("rule-a", 0, "F"), ("rule-b", 1, "V")] {
        db.execute("INSERT INTO url_rules(local_id,host,path_prefix,target_kind,ask,sort_order,created_at,content_edited_at,target_edited_at,content_stamp,target_stamp,pending_local_edit,rank,revision) VALUES(?,'é.test','/',0,0,?,?,?,?,40,30,1,?,0)",
            params![id,order,date,date,date,RankValue(StoredRank::new(rank.into(),20).unwrap())]).unwrap();
    }
    db.execute("UPDATE store_meta SET storage_commit_sequence=2", [])
        .unwrap();
    fixture
}

#[test]
fn admitted_rules_and_bookmarks_share_one_account_writer_without_cross_kind_claims() {
    let fixture = fixture();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    store
        .execute_at(store.token(), &request(70, "new"), date())
        .unwrap();
    let hosts: Vec<String> = store
        .db
        .prepare("SELECT host FROM url_rules ORDER BY local_id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(hosts, ["é.test", "é.test"]);
    assert_eq!(header(&store.db).unwrap(), (1, 3));
}

fn published_fixture() -> Fixture {
    let fixture = fixture();
    let db = fixture.connection();
    let identity = RuleUuid::from_uuid_bytes([4; 16]);
    let mut rule = wire::UrlRuleEntity {
        rule_uuid: identity.as_str().to_owned(),
        host: Some(wire::SettingValue::string("é.test", 40)),
        path_prefix: Some(wire::SettingValue::string("/", 40)),
        ask: Some(wire::SettingValue {
            value: Some(wire::Scalar::Bool(false)),
            updated_at_ms: 40,
            unknown: vec![0x78, 5],
        }),
        target_space_uuid: Some(wire::SettingValue::string("default-space", 80)),
        rank: Some(wire::SettingValue::string("F", 77)),
        created_at_ms: 100,
        source: 3,
        unknown: vec![0x78, 2],
    };
    rule.host.as_mut().unwrap().unknown = vec![0x78, 3];
    rule.path_prefix.as_mut().unwrap().unknown = vec![0x78, 4];
    let server = wire::PhiEntity {
        kind: Some(wire::EntityKind::UrlRule(rule)),
        unknown: vec![0xa0, 6, 1],
    };
    let mut pending = server.clone();
    pending.unknown = vec![0xa0, 6, 99];
    db.execute(
        "UPDATE url_rules SET sync_uuid=?,target_stamp=80,rank=? WHERE local_id='rule-a'",
        params![
            identity.as_bytes(),
            RankValue(StoredRank::new("F".into(), 77).unwrap())
        ],
    )
    .unwrap();
    db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,reconciled_payload,pending_outbound,comparison_version,local_claim,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(5,?,'server-rule',2,?,?,?,1,'rule-a',0,0,0,0,0,0,0,0,0)",params![identity.as_bytes(),server.encode(),server.encode(),pending.encode()]).unwrap();
    fixture
}

#[test]
fn opaque_rule_names_and_baselines_survive_content_updates_and_restart() {
    for name in ["opaque-rule", "a\0b", "é", "e\u{301}", "ǅ"] {
        let fixture = published_fixture();
        let db = fixture.connection();
        let mut original = Vec::new();
        for column in ["server_payload", "reconciled_payload", "pending_outbound"] {
            let bytes: Vec<u8> = db
                .query_row(
                    &format!("SELECT {column} FROM entity_cursors WHERE kind=5"),
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let mut entity = wire::PhiEntity::decode(&bytes).unwrap();
            let Some(wire::EntityKind::UrlRule(rule)) = &mut entity.kind else {
                panic!()
            };
            rule.rule_uuid = name.into();
            let bytes = entity.encode();
            db.execute(
                &format!("UPDATE entity_cursors SET {column}=? WHERE kind=5"),
                [&bytes],
            )
            .unwrap();
            original.push(bytes);
        }
        db.execute(
            "UPDATE url_rules SET sync_uuid=? WHERE local_id='rule-a'",
            [name.as_bytes()],
        )
        .unwrap();
        db.execute(
            "UPDATE entity_cursors SET identity=? WHERE kind=5",
            [name.as_bytes()],
        )
        .unwrap();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let mut command = batch();
        let Command::EditRules(c) = &mut command.command else {
            panic!()
        };
        c.creates.clear();
        c.deletes.clear();
        c.edits[0].target = None;
        c.edits[0].index = None;
        let outcome = store.execute_at(store.token(), &command, date()).unwrap();
        let (identity, server, pending): (Vec<u8>, Vec<u8>, Vec<u8>) = store
            .db
            .query_row(
                "SELECT identity,server_payload,pending_outbound FROM entity_cursors WHERE kind=5",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(identity, name.as_bytes());
        assert_eq!(server, original[0]);
        let entity = wire::PhiEntity::decode(&pending).unwrap();
        let Some(wire::EntityKind::UrlRule(rule)) = entity.kind else {
            panic!()
        };
        assert_eq!(rule.rule_uuid, name);
        let digest = fixture.scan().digest();
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        assert_eq!(fixture.scan().digest(), digest);
        assert_eq!(
            store.execute_at(store.token(), &command, date()).unwrap(),
            outcome
        );
    }
}
fn local(id: &str) -> LocalRuleId {
    LocalRuleId::new(id.into()).unwrap()
}
fn batch() -> Request {
    Request {
        operation: OperationId::from_bytes([71; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: Some(StoreRevision::new(0).unwrap()),
        command: Command::EditRules(rules::Request {
            edits: vec![rules::Edit {
                id: local("rule-a"),
                content: Some(Content {
                    host: " New.Test. ".into(),
                    path: None,
                    ask: true,
                }),
                target: Some(Target::Kiosk),
                index: Some(0),
            }],
            creates: vec![rules::Create {
                content: Content {
                    host: "created.test".into(),
                    path: Some("/%2F".into()),
                    ask: false,
                },
                target: Target::Default,
                index: None,
            }],
            deletes: vec![local("rule-b")],
        }),
    }
}
fn pending(db: &Connection) -> wire::PhiEntity {
    wire::PhiEntity::decode(&raw_pending(db)).unwrap()
}
fn raw_pending(db: &Connection) -> Vec<u8> {
    db.query_row(
        "SELECT pending_outbound FROM entity_cursors WHERE kind=5 AND local_claim='rule-a'",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

#[test]
fn rules_commit_grouped_content_target_rank_ids_and_retry_receipt_once() {
    let fixture = published_fixture();
    let request = batch();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    store.failure = Some(Failure::Commit);
    assert_eq!(
        store.execute_at(store.token(), &request, date()),
        Err(Error::CommitOutcomeUnknown)
    );
    assert_eq!(
        store.execute_at(store.token(), &request, date()),
        Err(Error::Fenced)
    );
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    let Outcome::RulesCreated { revision, ids } = &outcome else {
        panic!()
    };
    assert_eq!(revision.get(), 1);
    assert_eq!(ids.len(), 1);
    let (id, identity) = phi_core::ids::generate_rule_ids(request.store, request.operation, 0);
    assert_eq!(ids, &vec![id]);
    let created:(Vec<u8>,String,i64,i64)=store.db.query_row("SELECT sync_uuid,path_prefix,content_stamp,target_stamp FROM url_rules WHERE local_id=?",[ids[0].as_str()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
    assert_eq!(
        created,
        (identity.as_bytes().to_vec(), "/".into(), 1123, 1123)
    );
    let edited:(String,i64,i64,i64,RankValue)=store.db.query_row("SELECT host,target_kind,content_stamp,target_stamp,rank FROM url_rules WHERE local_id='rule-a'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap();
    assert_eq!(
        (edited.0.as_str(), edited.1, edited.2, edited.3),
        ("new.test", 2, 1123, 1123)
    );
    assert_eq!(edited.4.0.stamp(), 1123);
    let payload = pending(&store.db);
    assert_eq!(payload.unknown, vec![0xa0, 6, 1]);
    let Some(wire::EntityKind::UrlRule(rule)) = payload.kind else {
        panic!()
    };
    assert_eq!(rule.unknown, vec![0x78, 2]);
    for (field, unknown) in [
        (rule.host.as_ref(), 3),
        (rule.path_prefix.as_ref(), 4),
        (rule.ask.as_ref(), 5),
    ] {
        let field = field.unwrap();
        assert_eq!(field.updated_at_ms, 1123);
        assert_eq!(field.unknown, vec![0x78, unknown]);
    }
    assert_eq!(wire::value(&rule.target_space_uuid).updated_at_ms, 80);
    assert_eq!(wire::value(&rule.target_space_uuid).str(), "default-space");
    assert_eq!(wire::value(&rule.rank).updated_at_ms, 77);
    assert_eq!(rule.source, 3);
    assert_eq!(rule.created_at_ms, 100);
    assert_eq!(header(&store.db).unwrap(), (1, 3));
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        outcome
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM url_rules", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        3
    );
    let mut other = request.clone();
    let Command::EditRules(c) = &mut other.command else {
        panic!()
    };
    c.creates[0].content.ask = true;
    assert_eq!(
        store.execute_at(store.token(), &other, date()),
        Err(Error::OperationIdConflict)
    );
}

#[test]
fn rule_rows_and_cursor_intent_rollback_at_every_batch_boundary() {
    let points = [
        Failure::Reservation,
        Failure::RuleRow(0),
        Failure::RuleIntent(0),
        Failure::RuleRow(1),
        Failure::RuleIntent(1),
        Failure::RuleRow(2),
        Failure::RuleIntent(2),
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
    ];
    for target in [Target::Kiosk, Target::Incognito] {
        for point in points {
            let fixture = published_fixture();
            let before = fixture.scan().digest();
            let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
            let mut store = Store::open(&mut control, &fixture.path).unwrap();
            let mut request = batch();
            let Command::EditRules(ref mut rules) = request.command else {
                panic!()
            };
            rules.edits[0].target = Some(target.clone());
            rules.creates[0].target = target.clone();
            store.failure = Some(point);
            assert_eq!(
                store.execute_at(store.token(), &request, date()),
                Err(Error::Storage(None)),
                "{point:?}"
            );
            assert_eq!(fixture.scan().digest(), before, "{point:?}");
            store.failure = None;
            assert!(matches!(
                store.execute_at(store.token(), &request, date()).unwrap(),
                Outcome::RulesCreated { .. }
            ));
        }
    }
}

#[test]
fn rule_noops_and_index_only_cleanup_do_not_reserve_or_rewrite_payloads() {
    for gap in [false, true] {
        let fixture = published_fixture();
        let db = fixture.connection();
        let mut raw = raw_pending(&db);
        // A valid noncanonical field order makes a needless decode/re-encode
        // detectable even if its interpreted payload would compare equally.
        let mut prefix = raw.split_off(raw.len() - 3);
        prefix.extend(raw);
        db.execute(
            "UPDATE entity_cursors SET pending_outbound=? WHERE kind=5",
            [prefix],
        )
        .unwrap();
        drop(db);
        if gap {
            fixture
                .connection()
                .execute("UPDATE url_rules SET sort_order=sort_order+4", [])
                .unwrap();
        }
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let bytes = raw_pending(&store.db);
        let mut request = batch();
        let Command::EditRules(c) = &mut request.command else {
            panic!()
        };
        c.creates.clear();
        c.deletes.clear();
        c.edits[0].target = None;
        c.edits[0].index = None;
        c.edits[0].content = Some(Content {
            host: "E\u{301}.TEST. ".into(),
            path: Some("/".into()),
            ask: false,
        });
        let outcome = store.execute_at(store.token(), &request, date()).unwrap();
        assert_eq!(
            outcome,
            if gap {
                Outcome::Changed(StoreRevision::new(1).unwrap())
            } else {
                Outcome::Unchanged(StoreRevision::new(0).unwrap())
            }
        );
        assert_eq!(store.control.state().unwrap().high_water, 80);
        assert_eq!(raw_pending(&store.db), bytes);
        let row:(String,i64,i64,TimestampValue)=store.db.query_row("SELECT host,content_stamp,target_stamp,content_edited_at FROM url_rules WHERE local_id='rule-a'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
        assert_eq!(
            row,
            (
                "é.test".into(),
                40,
                80,
                TimestampValue(LocalTimestamp::from_unix_milliseconds(10))
            )
        );
    }
}

#[test]
fn published_and_never_sent_rules_keep_distinct_soft_delete_evidence_after_restart() {
    let fixture = published_fixture();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let mut create = batch();
    let Command::EditRules(c) = &mut create.command else {
        panic!()
    };
    c.edits.clear();
    c.deletes.clear();
    let Outcome::RulesCreated { ids, .. } =
        store.execute_at(store.token(), &create, date()).unwrap()
    else {
        panic!()
    };
    let delete = Request {
        operation: OperationId::from_bytes([72; 16]),
        expected_revision: Some(StoreRevision::new(1).unwrap()),
        command: Command::EditRules(rules::Request {
            deletes: vec![local("rule-a"), ids[0].clone()],
            ..Default::default()
        }),
        ..create.clone()
    };
    let outcome = store.execute_at(store.token(), &delete, date()).unwrap();
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &delete, date()).unwrap(),
        outcome
    );
    let saved:Vec<(i64,i64,Option<String>,bool,bool)>=store.db.prepare("SELECT pending_delete,deleted_before_publish,local_claim,server_payload IS NOT NULL,pending_outbound IS NOT NULL FROM entity_cursors WHERE kind=5 ORDER BY pending_delete DESC").unwrap().query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap().collect::<Result<_,_>>().unwrap();
    assert_eq!(
        saved,
        vec![(1, 0, None, true, false), (0, 1, None, false, false)]
    );
    assert_eq!(store.db.query_row("SELECT count(*) FROM url_rules WHERE deleted_at IS NOT NULL AND delete_decided_at IS NOT NULL AND pending_local_edit=1",[],|r|r.get::<_,i64>(0)).unwrap(),2);
}

#[test]
fn unavailable_rule_target_rejects_the_whole_batch_without_clock_or_partial_content() {
    for unavailable in 0..3 {
        let fixture = published_fixture();
        if unavailable != 0 {
            let db = fixture.connection();
            let date = TimestampValue(LocalTimestamp::from_unix_milliseconds(10));
            db.execute(
                "INSERT INTO spaces VALUES('hidden','Default','name','#123456','',0,0,?,?,?,0)",
                params![date, date, if unavailable == 1 { 1 } else { 0 }],
            )
            .unwrap();
            if unavailable == 2 {
                db.execute("UPDATE profiles SET availability=1", [])
                    .unwrap();
            }
        }
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let before = pending(&store.db).encode();
        let mut request = batch();
        let Command::EditRules(c) = &mut request.command else {
            panic!()
        };
        c.edits[0].target = Some(Target::Space(LocalSpaceId::new("hidden".into()).unwrap()));
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::Rejected {
                revision: StoreRevision::new(0).unwrap(),
                reason: Rejection::UnavailableOwner
            }
        );
        assert_eq!(store.control.state().unwrap().high_water, 80);
        assert_eq!(pending(&store.db).encode(), before);
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM url_rules WHERE host='é.test' AND deleted_at IS NULL",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            2
        );
    }
}

#[test]
fn soft_deleted_rule_without_a_cursor_deletion_disposition_cannot_mount() {
    let fixture = published_fixture();
    let db = fixture.connection();
    db.execute(
        "UPDATE url_rules SET deleted_at=created_at,delete_decided_at=90 WHERE local_id='rule-a'",
        [],
    )
    .unwrap();
    db.execute(
        "UPDATE entity_cursors SET local_claim=NULL,pending_outbound=NULL WHERE kind=5",
        [],
    )
    .unwrap();
    drop(db);
    let before = fixture.scan().digest();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    assert!(Store::open(&mut control, &fixture.path).is_err());
    assert_eq!(fixture.scan().digest(), before);
}

#[test]
fn rule_identity_payload_and_recovery_mismatches_preserve_evidence_and_refuse_mount() {
    for invalid in 0..11 {
        let fixture = published_fixture();
        let db = fixture.connection();
        match invalid {
            0 => {
                db.execute("DELETE FROM entity_cursors WHERE kind=5", [])
                    .unwrap();
            }
            1 => {
                db.execute("UPDATE entity_cursors SET local_claim='a' WHERE kind=5", [])
                    .unwrap();
            }
            2 => {
                db.execute(
                    "UPDATE url_rules SET host='unprojected.test' WHERE local_id='rule-a'",
                    [],
                )
                .unwrap();
            }
            3 => {
                db.execute(
                    "UPDATE entity_cursors SET pending_outbound=x'ff' WHERE kind=5",
                    [],
                )
                .unwrap();
            }
            4 => {
                let mut payload = pending(&db);
                let Some(wire::EntityKind::UrlRule(rule)) = &mut payload.kind else {
                    panic!()
                };
                rule.ask.as_mut().unwrap().value = Some(wire::Scalar::String(String::new()));
                db.execute(
                    "UPDATE entity_cursors SET pending_outbound=? WHERE kind=5",
                    [payload.encode()],
                )
                .unwrap();
            }
            5 => {
                db.execute(
                    "UPDATE url_rules SET deleted_at=created_at WHERE local_id='rule-a'",
                    [],
                )
                .unwrap();
            }
            6 => {
                db.execute(
                    "UPDATE url_rules SET merge_partner_uuid=sync_uuid WHERE local_id='rule-a'",
                    [],
                )
                .unwrap();
            }
            7 => {
                db.execute("UPDATE entity_cursors SET pending_outbound=NULL,server_payload=NULL,reconciled_payload=NULL WHERE kind=5",[]).unwrap();
            }
            8 => {
                db.execute("UPDATE entity_cursors SET server_payload=(SELECT server_payload FROM entity_cursors WHERE kind=3) WHERE kind=5",[]).unwrap();
            }
            9 => {
                db.execute(
                    "UPDATE entity_cursors SET comparison_version=2 WHERE kind=5",
                    [],
                )
                .unwrap();
            }
            _ => {
                db.execute("UPDATE entity_cursors SET pending_delete=1,delete_decided_at=90,local_claim=NULL,pending_outbound=NULL WHERE kind=5",[]).unwrap();
            }
        }
        drop(db);
        let before = fixture.scan().digest();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let state = control.state().unwrap();
        let checkpoint = control.checkpoint().unwrap();
        assert!(
            Store::open(&mut control, &fixture.path).is_err(),
            "{invalid}"
        );
        assert_eq!(fixture.scan().digest(), before, "{invalid}");
        assert_eq!(control.state().unwrap(), state);
        assert_eq!(control.checkpoint().unwrap(), checkpoint);
    }
}

#[test]
fn matching_local_handle_text_in_two_families_does_not_alias_claims() {
    let fixture = published_fixture();
    let db = fixture.connection();
    db.execute(
        "UPDATE url_rules SET local_id='a' WHERE local_id='rule-a'",
        [],
    )
    .unwrap();
    db.execute("UPDATE entity_cursors SET local_claim='a' WHERE kind=5", [])
        .unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    store
        .execute_at(store.token(), &request(75, "bookmark"), date())
        .unwrap();
    let mut edit = batch();
    edit.expected_revision = Some(StoreRevision::new(1).unwrap());
    let Command::EditRules(c) = &mut edit.command else {
        panic!()
    };
    c.creates.clear();
    c.deletes.clear();
    c.edits[0].id = local("a");
    store.execute_at(store.token(), &edit, date()).unwrap();
    assert_eq!(title(&store.db), "bookmark");
    assert_eq!(
        store
            .db
            .query_row("SELECT host FROM url_rules WHERE local_id='a'", [], |r| {
                r.get::<_, String>(0)
            })
            .unwrap(),
        "new.test"
    );
}

#[test]
fn absent_local_rule_rank_uses_retained_published_rank_and_refuses_invalid_rank() {
    for invalid in [false, true] {
        let f = published_fixture();
        let db = f.connection();
        db.execute("UPDATE url_rules SET rank=NULL WHERE local_id='rule-a'", [])
            .unwrap();
        if invalid {
            for column in ["server_payload", "reconciled_payload", "pending_outbound"] {
                let bytes: Vec<u8> = db
                    .query_row(
                        &format!("SELECT {column} FROM entity_cursors WHERE kind=5"),
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                let mut e = wire::PhiEntity::decode(&bytes).unwrap();
                if let Some(wire::EntityKind::UrlRule(r)) = &mut e.kind {
                    r.rank = Some(wire::SettingValue::string("!invalid", 77));
                }
                db.execute(
                    &format!("UPDATE entity_cursors SET {column}=? WHERE kind=5"),
                    [e.encode()],
                )
                .unwrap();
            }
        }
        drop(db);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let mut r = batch();
        let Command::EditRules(c) = &mut r.command else {
            panic!()
        };
        c.edits.clear();
        c.deletes.clear();
        c.creates[0].index = Some(1);
        let before = raw_pending(&store.db);
        let out = store.execute_at(store.token(), &r, date()).unwrap();
        if invalid {
            assert!(matches!(out, Outcome::Rejected { .. }));
        } else {
            assert!(matches!(out, Outcome::RulesCreated { .. }));
            let local: Option<RankValue> = store
                .db
                .query_row(
                    "SELECT rank FROM url_rules WHERE local_id='rule-a'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(
                local.is_none(),
                "untouched baseline must not be restamped or materialized"
            );
        }
        assert_eq!(raw_pending(&store.db), before);
    }
}

#[test]
fn missing_rank_cursor_is_invalid_data_not_a_storage_failure() {
    let f = published_fixture();
    f.connection()
        .execute("UPDATE url_rules SET rank=NULL WHERE local_id='rule-a'", [])
        .unwrap();
    f.connection()
        .execute("DELETE FROM entity_cursors WHERE kind=5", [])
        .unwrap();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    assert!(matches!(
        Store::open(&mut control, &f.path),
        Err(Error::InvalidData)
    ));
}

#[test]
fn generic_incognito_rules_have_independent_storage_receipts_and_cleanup_recovery() {
    let f = fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let mut command = batch();
    let Command::EditRules(ref mut rules) = command.command else {
        panic!()
    };
    rules.edits[0].target = Some(Target::Incognito);
    rules.creates[0].target = Target::Incognito;
    let mut changed = command.clone();
    let Command::EditRules(ref mut rules) = changed.command else {
        panic!()
    };
    rules.creates[0].target = Target::Kiosk;
    assert_ne!(command.digest(), changed.digest());
    store.failure = Some(Failure::Commit);
    assert_eq!(
        store.execute_at(store.token(), &command, date()),
        Err(Error::CommitOutcomeUnknown)
    );
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let receipt = store.execute_at(store.token(), &command, date()).unwrap();
    let Outcome::RulesCreated { ids, .. } = &receipt else {
        panic!()
    };
    assert_eq!(ids.len(), 1);
    let rows:Vec<(i64,Option<String>,i64)>=store.db.prepare("SELECT target_kind,space_id,sort_order FROM url_rules WHERE deleted_at IS NULL ORDER BY sort_order").unwrap().query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap().collect::<Result<_,_>>().unwrap();
    assert_eq!(rows, vec![(3, None, 0), (3, None, 1)]);
    assert_eq!(
        store.execute_at(store.token(), &command, date()).unwrap(),
        receipt
    );
    assert_eq!(
        store.execute_at(store.token(), &changed, date()),
        Err(Error::OperationIdConflict)
    );
    crate::data::tests::cleanup_tests::prepare_confirmed(&mut store);
    let op = OperationId::from_bytes([234; 16]);
    store
        .stage_sync_cleanup(
            store.token(),
            op,
            OperationId::from_bytes([191; 16]),
            cleanup::Mode::Reconfigure,
        )
        .unwrap();
    cleanup_tests::quiesce(&mut store, op);
    store.retire_local_sync_metadata(store.token(), op).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let mut edit = command.clone();
    edit.operation = OperationId::from_bytes([235; 16]);
    edit.expected_revision = None;
    edit.command = Command::EditRules(rules::Request {
        edits: vec![rules::Edit {
            id: local("rule-a"),
            content: None,
            target: Some(Target::Kiosk),
            index: Some(0),
        }],
        ..Default::default()
    });
    store.execute_at(store.token(), &edit, date()).unwrap();
    let targets: Vec<i64> = store
        .db
        .prepare("SELECT target_kind FROM url_rules WHERE deleted_at IS NULL ORDER BY target_kind")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(targets, vec![2, 3]);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
