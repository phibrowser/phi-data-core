use super::*;
use crate::data::sync::journal;
use phi_core::{
    ids::{BatchId, LocalRuleId},
    rules::{self, Content, Target},
    sync::prepared::{Artifact, Context, EntityKey, Snapshot},
    wire::{EntityKind, PhiEntity, Scalar, SettingValue, UrlRuleEntity},
};

#[path = "data_sync_rule_app_host_tests.rs"]
mod app_hosts;
#[path = "data_sync_rule_deletion_tests.rs"]
mod deletion;
#[path = "data_sync_rule_numeric_tests.rs"]
mod numeric;
#[path = "data_sync_rule_provenance_tests.rs"]
mod provenance;
#[path = "data_sync_rule_publish_tests.rs"]
mod publication;
#[path = "data_sync_rule_replica_tests.rs"]
mod replicas;
#[path = "data_sync_rule_scale_tests.rs"]
mod scale;
#[path = "data_sync_rule_tail_tests.rs"]
mod tail;

fn rule(id: &str, owner: &str, host: &str, ask: bool, stamp: i64) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::UrlRule(UrlRuleEntity {
            rule_uuid: id.into(),
            host: Some(SettingValue::string(host, stamp)),
            path_prefix: Some(SettingValue::string("/", stamp)),
            ask: Some(SettingValue {
                value: Some(Scalar::Bool(ask)),
                updated_at_ms: stamp,
                unknown: vec![0x78, 5],
            }),
            target_space_uuid: Some(SettingValue::string(owner, stamp)),
            rank: Some(SettingValue::string("F", stamp)),
            created_at_ms: 100,
            source: 3,
            unknown: vec![0x78, 2],
        })),
        unknown: vec![0xa0, 6, 1],
    }
    .encode()
}
fn arrival(version: u64, payload: &[u8]) -> Vec<u8> {
    let key = EntityKey::from_payload(payload).unwrap();
    let sealed =
        phi_core::keys::seal_symmetric(payload, &SymmetricKey::from_bytes(&[34; 32]).unwrap())
            .unwrap();
    entity(&key.tag().unwrap(), version, false, &sealed)
}
fn local(store: &mut Store<'_, '_>) -> LocalRuleId {
    local_rule(store, 239, "example.test")
}
fn local_rule(store: &mut Store<'_, '_>, operation: u8, host: &str) -> LocalRuleId {
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([operation; 16]),
        expected_revision: None,
        command: Command::EditRules(rules::Request {
            creates: vec![rules::Create {
                content: Content {
                    host: host.into(),
                    path: Some("/".into()),
                    ask: true,
                },
                target: Target::Incognito,
                index: None,
            }],
            ..Default::default()
        }),
    };
    let Outcome::RulesCreated { ids, .. } =
        store.execute_at(store.token(), &request, date()).unwrap()
    else {
        panic!()
    };
    ids[0].clone()
}
fn count(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM url_rules WHERE deleted_at IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

fn space_payload(id: &str, profile: &str) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::Space(wire::SpaceEntity {
            space_uuid: id.into(),
            profile_uuid: Some(SettingValue::string(profile, 100)),
            name: Some(SettingValue::string("Target", 100)),
            rank: Some(SettingValue::string("F", 100)),
            color_hex: Some(SettingValue::string("#123456", 100)),
            icon_name: Some(SettingValue::string("circle", 100)),
            created_at_ms: 1,
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode()
}

#[test]
fn invalid_rule_values_remain_held_while_blank_owner_keeps_exact_parked_evidence() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let blank = rule("blank-owner", "", "valid.test", false, 100);
    let empty = rule("empty-host", "incognito-space", "", false, 100);
    let mut malformed = PhiEntity::decode(&rule(
        "bad-ask",
        "incognito-space",
        "valid.test",
        false,
        100,
    ))
    .unwrap();
    let Some(EntityKind::UrlRule(r)) = &mut malformed.kind else {
        panic!()
    };
    r.ask = Some(SettingValue::string("false", 100));
    let mut rank = PhiEntity::decode(&rule(
        "bad-rank",
        "incognito-space",
        "valid.test",
        false,
        100,
    ))
    .unwrap();
    let Some(EntityKind::UrlRule(r)) = &mut rank.kind else {
        panic!()
    };
    r.rank = Some(SettingValue::string("!", 100));
    let payloads = [blank.clone(), empty, malformed.encode(), rank.encode()];
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"refused-rules",
            false,
            &payloads.iter().map(|p| arrival(1, p)).collect::<Vec<_>>(),
        ),
    )
    .unwrap();
    assert_eq!(count(&store), 0);
    let (server, pending, owner): (Vec<u8>,Vec<u8>,Option<Vec<u8>>) = store.db.query_row("SELECT server_payload,pending_inbound,pending_owner_uuid FROM entity_cursors WHERE kind=5",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    assert_eq!(server, blank);
    assert_eq!(pending, blank);
    assert_eq!(owner, None);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM entity_cursors WHERE kind=5",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=5 AND disposition=0",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        3
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"rechecked-refusals", false, &[]),
    )
    .unwrap();
    assert_eq!(count(&store), 0);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT pending_inbound FROM entity_cursors WHERE kind=5",
                [],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        blank
    );
}

#[test]
fn aliased_rule_identities_refuse_the_whole_page_without_materializing_a_prefix() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    let before = f.scan();
    assert!(matches!(
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"ambiguous",
                false,
                &[
                    arrival(
                        1,
                        &rule("safe-rule", "incognito-space", "safe.test", false, 100)
                    ),
                    arrival(
                        1,
                        &rule("caf\u{e9}", "incognito-space", "one.test", false, 100)
                    ),
                    arrival(
                        1,
                        &rule("cafe\u{301}", "incognito-space", "two.test", false, 100)
                    ),
                ]
            )
        ),
        Err(Error::RecoveryRequired)
    ));
    assert_eq!(f.scan(), before);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(count(&store), 0);
}

#[test]
fn held_server_evidence_for_a_local_rule_identity_prevents_rekey_adoption_elsewhere() {
    for mode in 0..3 {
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
        let key = EntityKey::from_payload(&original).unwrap();
        let held = if mode == 2 {
            entity(&key.tag().unwrap(), 1, true, b"")
        } else if mode == 1 {
            entity(&key.tag().unwrap(), 1, false, b"unreadable")
        } else {
            let mut malformed = PhiEntity::decode(&original).unwrap();
            let Some(EntityKind::UrlRule(r)) = &mut malformed.kind else {
                panic!()
            };
            r.ask = Some(SettingValue::string("unknown-format", 100));
            arrival(1, &malformed.encode())
        };
        let remote = rule("other-rule", "incognito-space", "example.test", false, 10);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"reserved-old-identity",
                false,
                &[held, arrival(1, &remote)],
            ),
        )
        .unwrap();
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT sync_uuid FROM url_rules WHERE local_id=?",
                    [local.as_str()],
                    |r| r.get::<_, Vec<u8>>(0)
                )
                .unwrap(),
            key.identity
        );
        assert_eq!(count(&store), 2);
        let retained = if mode == 2 {
            "SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=? AND reason=5 AND disposition=7)"
        } else {
            "SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=? AND disposition=0)"
        };
        assert!(
            store
                .db
                .query_row(retained, [key.tag().unwrap()], |r| r.get::<_, bool>(0))
                .unwrap()
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM lifecycle_journals WHERE kind=14",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn parked_rule_move_preserves_later_local_content_and_reorders_both_actual_buckets() {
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
            b"two-rules",
            false,
            &[
                arrival(1, &rule("rule-a", "incognito-space", "a.test", false, 100)),
                arrival(1, &rule("rule-b", "incognito-space", "b.test", false, 100)),
            ],
        ),
    )
    .unwrap();
    let local: String = store
        .db
        .query_row(
            "SELECT local_id FROM url_rules WHERE sync_uuid=CAST('rule-a' AS BLOB)",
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
            b"waiting-for-target",
            false,
            &[arrival(
                2,
                &rule("rule-a", "new-space", "a.test", false, 200),
            )],
        ),
    )
    .unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT target_kind FROM url_rules WHERE local_id=?",
                [&local],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        3
    );
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([238; 16]),
        expected_revision: None,
        command: Command::EditRules(rules::Request {
            edits: vec![rules::Edit {
                id: LocalRuleId::new(local.clone()).unwrap(),
                content: Some(Content {
                    host: "edited.test".into(),
                    path: Some("/".into()),
                    ask: true,
                }),
                target: None,
                index: None,
            }],
            ..Default::default()
        }),
    };
    store.execute_at(store.token(), &request, date()).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let (profile, name) = metadata_tests::mapped(&store);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"move-completed",
            false,
            &[
                arrival(1, &metadata_tests::profile(&profile, &name, 100)),
                arrival(1, &space_payload("new-space", &profile)),
                arrival(1, &rule("rule-c", "new-space", "c.test", false, 100)),
            ],
        ),
    )
    .unwrap();
    let (host,ask,target,order,stamp,pending):(String,bool,i64,i64,i64,bool) = store.db.query_row("SELECT host,ask,target_kind,sort_order,content_stamp,pending_local_edit FROM url_rules WHERE local_id=?",[&local],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).unwrap();
    assert_eq!(
        (host, ask, target, order, stamp, pending),
        ("edited.test".into(), true, 1, 0, 1123, true)
    );
    for (id, order) in [("rule-b", 0), ("rule-c", 1)] {
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT sort_order FROM url_rules WHERE sync_uuid=?",
                    [id.as_bytes()],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            order
        );
    }
    assert!(store.db.query_row("SELECT pending_inbound IS NULL AND pending_outbound IS NOT NULL FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_page_normalizes_materialized_values_but_preserves_exact_server_and_unknowns() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    let original = rule(
        "remote-rule",
        "incognito-space",
        "  EXAMPLE.TEST  ",
        false,
        200,
    );
    let received = arrival(1, &original);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"rule-landed", false, std::slice::from_ref(&received)),
    )
    .unwrap();
    assert_eq!(count(&store), 1);
    let (local, host, target, space): (String, String, i64, Option<String>) = store
        .db
        .query_row(
            "SELECT local_id,host,target_kind,space_id FROM url_rules",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_ne!(local, "remote-rule");
    assert_eq!((host, target, space), ("example.test".into(), 3, None));
    let (server, merged, claim): (Vec<u8>, Vec<u8>, String) = store
        .db
        .query_row(
            "SELECT server_payload,reconciled_payload,local_claim FROM entity_cursors WHERE kind=5",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(server, original);
    assert_eq!(claim, local);
    let e = PhiEntity::decode(&merged).unwrap();
    assert_eq!(e.unknown, vec![0xa0, 6, 1]);
    let Some(EntityKind::UrlRule(r)) = e.kind else {
        panic!()
    };
    assert_eq!(
        wire::value(&r.host),
        &SettingValue::string("example.test", 200)
    );
    assert_eq!(r.ask.unwrap().unknown, vec![0x78, 5]);
    assert_eq!(r.unknown, vec![0x78, 2]);
    assert_eq!(r.source, 3);
    assert_eq!(r.created_at_ms, 100);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"duplicate", false, &[received]),
    )
    .unwrap();
    assert_eq!(count(&store), 1);
    assert_eq!(
        store
            .db
            .query_row("SELECT local_id FROM url_rules", [], |r| r
                .get::<_, String>(0))
            .unwrap(),
        local
    );
}

#[test]
fn rule_adoption_retires_only_never_dispatched_identity_and_keeps_local_command_stamps() {
    for uncertain in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let id = local(&mut store);
        let original = crate::data::rules::projection::project(&store.db, id.as_str())
            .unwrap()
            .unwrap()
            .encode();
        let old_key = EntityKey::from_payload(&original).unwrap();
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"initial-drain", false, &[]),
        )
        .unwrap();
        let state = store.sync_state(store.token()).unwrap().unwrap();
        let batch = BatchId::from_bytes([240; 16]);
        let mut j = journal::Journal::new(
            Artifact::prepare(
                Context {
                    store: store.token.store,
                    batch,
                    request: OperationId::from_bytes([241; 16]),
                    parent: None,
                    security_generation: store.token.security,
                    enrollment_epoch: state.enrollment_epoch,
                },
                vec![Snapshot {
                    key: old_key.clone(),
                    local_claim: Some(id.as_str().into()),
                    projection: Some(original.clone()),
                    local_revision: header(&store.db).unwrap().0,
                    base_server_id: None,
                    base_server_version: 0,
                    scope_generation: None,
                    deleted: false,
                    dependencies: vec![],
                }],
                state.birthday.as_deref().unwrap(),
                "current-device",
                &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
            )
            .unwrap(),
        );
        if uncertain {
            j.begin_attempt().unwrap();
        }
        let exact = j.artifact.record().clone();
        store
            .commit_lifecycle(|db| journal::insert(db, &j, |_| Ok(())))
            .unwrap();
        let h = begin(&mut store, &private, &proof);
        let remote = rule("adopted-rule", "incognito-space", "example.test", false, 10);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"adoption", false, &[arrival(1, &remote)]),
        )
        .unwrap();
        let (identity, ask, stamp): (Vec<u8>, bool, i64) = store
            .db
            .query_row(
                "SELECT sync_uuid,ask,content_stamp FROM url_rules WHERE local_id=?",
                [id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert!(ask);
        assert_eq!(stamp, 1123);
        let retained = journal::read(&store.db, batch).unwrap().unwrap();
        assert_eq!(retained.artifact.record(), &exact);
        if uncertain {
            assert_eq!(identity, old_key.identity);
            assert_eq!(retained.status, journal::Status::OutcomeUnknown);
            assert_eq!(count(&store), 2);
        } else {
            assert_eq!(identity, b"adopted-rule");
            assert_eq!(retained.status, journal::Status::WithdrawnUnsent);
            assert_eq!(count(&store), 1);
            assert!(
                !store
                    .db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=5 AND identity=?)",
                        [old_key.identity],
                        |r| r.get::<_, bool>(0)
                    )
                    .unwrap()
            );
            let projected = crate::data::rules::projection::project(&store.db, id.as_str())
                .unwrap()
                .unwrap();
            let Some(EntityKind::UrlRule(projected)) = projected.kind else {
                panic!()
            };
            let Some(EntityKind::UrlRule(before)) = PhiEntity::decode(&original).unwrap().kind
            else {
                panic!()
            };
            assert_eq!(projected.rank, before.rank);
            assert_eq!(projected.host.unwrap().updated_at_ms, 1123);
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn parked_rule_lands_when_its_real_space_arrives_without_another_rule_download() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let remote = rule("parked-rule", "space-25", "EXAMPLE.TEST", false, 100);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"parked", false, &[arrival(1, &remote)]),
    )
    .unwrap();
    assert_eq!(count(&store), 0);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT server_payload FROM entity_cursors WHERE kind=5",
                [],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        remote
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let (profile, name) = metadata_tests::mapped(&store);
    let mut arrivals = vec![arrival(1, &metadata_tests::profile(&profile, &name, 100))];
    for index in 0..26 {
        let space = PhiEntity {
            kind: Some(EntityKind::Space(wire::SpaceEntity {
                space_uuid: format!("space-{index:02}"),
                profile_uuid: Some(SettingValue::string(&profile, 100)),
                name: Some(SettingValue::string("Target", 100)),
                rank: Some(SettingValue::string("F", 100)),
                color_hex: Some(SettingValue::string("#123456", 100)),
                icon_name: Some(SettingValue::string("circle", 100)),
                created_at_ms: 1,
                ..Default::default()
            })),
            ..Default::default()
        }
        .encode();
        arrivals.push(arrival(1, &space));
    }
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"mapped", false, &arrivals)).unwrap();
    assert_eq!(count(&store), 0);
    assert!(
        !store
            .materialize_sync_spaces(store.token(), &h, 1000)
            .unwrap()
            .more
    );
    assert_eq!(count(&store), 1);
    assert!(store.db.query_row("SELECT pending_inbound IS NULL AND pending_owner_uuid IS NULL FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
    assert!(store.db.query_row("SELECT EXISTS(SELECT 1 FROM url_rules r JOIN space_mappings m ON m.local_ref_id=r.space_id WHERE r.target_kind=1 AND m.global_uuid=CAST('space-25' AS BLOB))",[],|r|r.get::<_,bool>(0)).unwrap());
    assert!(
        store
            .db
            .query_row(
                "SELECT pending_outbound IS NOT NULL FROM entity_cursors WHERE kind=5",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_rank_projection_includes_all_live_siblings_and_uses_only_host_content_stamp() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let mut a =
        PhiEntity::decode(&rule("rule-a", "incognito-space", "a.test", false, 200)).unwrap();
    let Some(EntityKind::UrlRule(r)) = &mut a.kind else {
        panic!()
    };
    r.path_prefix.as_mut().unwrap().updated_at_ms = 9000;
    r.ask.as_mut().unwrap().updated_at_ms = 8000;
    let b = rule("rule-b", "incognito-space", "b.test", false, 200);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"ordered",
            false,
            &[arrival(1, &b), arrival(1, &a.encode())],
        ),
    )
    .unwrap();
    let ordered=store.db.prepare("SELECT CAST(sync_uuid AS TEXT),sort_order,content_stamp FROM url_rules ORDER BY sort_order").unwrap().query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?))).unwrap().collect::<Result<Vec<_>,_>>().unwrap();
    assert_eq!(
        ordered,
        vec![("rule-a".into(), 0, 200), ("rule-b".into(), 1, 200)]
    );
    let local: String = store
        .db
        .query_row(
            "SELECT local_id FROM url_rules WHERE sync_uuid=CAST('rule-a' AS BLOB)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let later = rule("rule-a", "incognito-space", "a.test", false, 300);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"rebaseline", false, &[arrival(2, &later)]),
    )
    .unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT content_stamp FROM url_rules WHERE local_id=?",
                [&local],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        300
    );
    let current = crate::data::rules::projection::project(&store.db, &local)
        .unwrap()
        .unwrap();
    let Some(EntityKind::UrlRule(current)) = current.kind else {
        panic!()
    };
    assert_eq!(current.host.unwrap().updated_at_ms, 300);
    assert_eq!(current.ask.unwrap().updated_at_ms, 300);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_adoption_rows_match_record_cursor_and_marker_are_one_durable_transaction() {
    for failure in (0..6).map(Failure::SyncRule).chain([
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
        let local = local(&mut store);
        let before_identity: Vec<u8> = store
            .db
            .query_row(
                "SELECT sync_uuid FROM url_rules WHERE local_id=?",
                [local.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        store.failure = Some(failure);
        let remote = rule("adopted-rule", "incognito-space", "example.test", false, 10);
        assert!(
            finish(
                &mut store,
                &h,
                &private,
                &page(b"atomic-rule", false, &[arrival(1, &remote)])
            )
            .is_err(),
            "{failure:?}"
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let identity: Vec<u8> = store
            .db
            .query_row(
                "SELECT sync_uuid FROM url_rules WHERE local_id=?",
                [local.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        let records: i64 = store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=14",
                [],
                |r| r.get(0),
            )
            .unwrap();
        if failure == Failure::Commit {
            assert_eq!(identity, b"adopted-rule");
            assert_eq!(records, 1);
            assert_eq!(
                store.sync_state(store.token()).unwrap().unwrap().marker,
                Some(b"atomic-rule".to_vec())
            );
        } else {
            assert_eq!(identity, before_identity);
            assert_eq!(records, 0);
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn malformed_rule_match_history_refuses_mount_without_rewriting_browsing_data() {
    for sql in [
        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=14",
        "UPDATE lifecycle_journals SET format_version=2 WHERE kind=14",
        "UPDATE lifecycle_journals SET expected_revision=expected_revision+1 WHERE kind=14",
        "UPDATE lifecycle_journals SET target_identity=CAST('other' AS BLOB) WHERE kind=14",
        "UPDATE lifecycle_journals SET request_id='invented' WHERE kind=14",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        local(&mut store);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"match",
                false,
                &[arrival(
                    1,
                    &rule("adopted-rule", "incognito-space", "example.test", false, 10),
                )],
            ),
        )
        .unwrap();
        store.db.execute_batch(sql).unwrap();
        drop(store);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn two_rule_matches_retire_one_mixed_batch_and_preserve_settings_intent_and_cleanup_history() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let a = local_rule(&mut store, 238, "a.test");
    let b = local_rule(&mut store, 239, "b.test");
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"before", false, &[])).unwrap();
    let state = store.sync_state(store.token()).unwrap().unwrap();
    let mut snapshots = Vec::new();
    for id in [&a, &b] {
        let bytes = crate::data::rules::projection::project(&store.db, id.as_str())
            .unwrap()
            .unwrap()
            .encode();
        snapshots.push(Snapshot {
            key: EntityKey::from_payload(&bytes).unwrap(),
            local_claim: Some(id.as_str().into()),
            projection: Some(bytes),
            local_revision: header(&store.db).unwrap().0,
            base_server_id: None,
            base_server_version: 0,
            scope_generation: None,
            deleted: false,
            dependencies: vec![],
        });
    }
    let setting = crate::data::settings::sync::publication(&store.db)
        .unwrap()
        .unwrap();
    snapshots.push(setting.clone());
    let batch = BatchId::from_bytes([240; 16]);
    let j = journal::Journal::new(
        Artifact::prepare(
            Context {
                store: store.token.store,
                batch,
                request: OperationId::from_bytes([241; 16]),
                parent: None,
                security_generation: store.token.security,
                enrollment_epoch: state.enrollment_epoch,
            },
            snapshots,
            state.birthday.as_deref().unwrap(),
            "current-device",
            &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
        )
        .unwrap(),
    );
    let original = j.artifact.record().clone();
    store
        .commit_lifecycle(|db| journal::insert(db, &j, |_| Ok(())))
        .unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"two-matches",
            false,
            &[
                arrival(1, &rule("remote-a", "incognito-space", "a.test", false, 10)),
                arrival(1, &rule("remote-b", "incognito-space", "b.test", false, 10)),
            ],
        ),
    )
    .unwrap();
    let retained = journal::read(&store.db, batch).unwrap().unwrap();
    assert_eq!(retained.status, journal::Status::WithdrawnUnsent);
    assert_eq!(retained.artifact.record(), &original);
    assert_eq!(retained.entries, [0, 0, 0]);
    assert_eq!(
        crate::data::settings::sync::publication(&store.db)
            .unwrap()
            .unwrap()
            .projection,
        setting.projection
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=14",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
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
    store
        .retire_local_sync_metadata(store.token(), cleanup)
        .unwrap();
    assert!(journal::read(&store.db, batch).unwrap().is_none());
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=14",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    assert_eq!(count(&store), 2);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
