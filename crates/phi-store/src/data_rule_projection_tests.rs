use super::*;

fn projected(db: &Connection, local: &str) -> Option<wire::PhiEntity> {
    crate::data::rules::projection::project(db, local).unwrap()
}

#[test]
fn rule_target_and_rank_intents_become_durable_without_reauthoring_stamps() {
    let f = published_fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let mut command = request(239, "unused");
    command.expected_revision = None;
    command.command = Command::EditRules(rules::Request {
        edits: vec![rules::Edit {
            id: local("rule-a"),
            content: None,
            target: Some(Target::Incognito),
            index: Some(0),
        }],
        ..Default::default()
    });
    store.failure = Some(Failure::Commit);
    assert_eq!(
        store.execute_at(store.token(), &command, date()),
        Err(Error::CommitOutcomeUnknown)
    );
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let result = store.execute_at(store.token(), &command, date()).unwrap();
    let first = projected(&store.db, "rule-a").unwrap();
    assert_eq!(pending(&store.db), first);
    let Some(wire::EntityKind::UrlRule(rule)) = &first.kind else {
        panic!()
    };
    assert_eq!(
        wire::value(&rule.target_space_uuid).str(),
        "incognito-space"
    );
    assert_eq!(wire::value(&rule.target_space_uuid).updated_at_ms, 1123);
    assert_eq!(wire::value(&rule.host).updated_at_ms, 40);
    let rank: RankValue = store
        .db
        .query_row(
            "SELECT rank FROM url_rules WHERE local_id='rule-a'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rule.rank.as_ref(), Some(rank.0.as_wire()));
    assert_eq!(first.unknown, vec![0xa0, 6, 1]);
    assert_eq!(rule.unknown, vec![0x78, 2]);
    assert_eq!(rule.host.as_ref().unwrap().unknown, vec![0x78, 3]);
    assert_eq!(rule.source, 3);
    assert_eq!(rule.created_at_ms, 10);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(projected(&store.db, "rule-a"), Some(first.clone()));
    assert_eq!(
        store
            .execute_at(
                store.token(),
                &command,
                LocalTimestamp::from_unix_milliseconds(9_999_999)
            )
            .unwrap(),
        result
    );
    assert_eq!(pending(&store.db), first);
}

#[test]
fn new_incognito_projection_needs_no_space_mapping_or_cursor_and_kiosk_stays_local() {
    let f = fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    for (op, target) in [(240, Target::Incognito), (241, Target::Kiosk)] {
        let mut command = request(op, "unused");
        command.expected_revision = None;
        command.command = Command::EditRules(rules::Request {
            creates: vec![rules::Create {
                content: Content {
                    host: "fresh.test".into(),
                    path: None,
                    ask: true,
                },
                target: target.clone(),
                index: None,
            }],
            ..Default::default()
        });
        let Outcome::RulesCreated { ids, .. } =
            store.execute_at(store.token(), &command, date()).unwrap()
        else {
            panic!()
        };
        let p = projected(&store.db, ids[0].as_str());
        if target == Target::Kiosk {
            assert!(p.is_none());
            continue;
        }
        let Some(wire::EntityKind::UrlRule(r)) = p.unwrap().kind else {
            panic!()
        };
        assert_eq!(wire::value(&r.target_space_uuid).str(), "incognito-space");
        assert_eq!(
            wire::value(&r.host).updated_at_ms,
            wire::value(&r.target_space_uuid).updated_at_ms
        );
        assert!(phi_core::rank::is_legal(wire::value(&r.rank).str()));
        assert_eq!(r.source, 0);
    }
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM spaces WHERE local_id LIKE '%incognito%'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn projection_requires_identity_mapping_and_logical_provenance_without_mutating_evidence() {
    let f = published_fixture();
    let db = f.connection();
    let before = pending(&db);
    db.execute(
        "UPDATE url_rules SET target_stamp=NULL WHERE local_id='rule-a'",
        [],
    )
    .unwrap();
    // An unchanged baseline target is sufficient; no new stamp is manufactured.
    let p = projected(&db, "rule-a").unwrap();
    let Some(wire::EntityKind::UrlRule(r)) = p.kind else {
        panic!()
    };
    assert_eq!(wire::value(&r.target_space_uuid).updated_at_ms, 80);
    db.execute(
        "UPDATE url_rules SET target_kind=3 WHERE local_id='rule-a'",
        [],
    )
    .unwrap();
    assert!(projected(&db, "rule-a").is_none());
    assert_eq!(pending(&db), before);
    db.execute("UPDATE url_rules SET target_stamp=90,content_stamp=NULL,host='unproven.test' WHERE local_id='rule-a'",[]).unwrap();
    assert!(projected(&db, "rule-a").is_none());
    let created = TimestampValue(LocalTimestamp::from_unix_milliseconds(10));
    db.execute(
        "INSERT INTO spaces VALUES('space-b','Default','B','#fff','',0,0,?,?,0,0)",
        params![created, created],
    )
    .unwrap();
    db.execute("UPDATE url_rules SET content_stamp=100,target_kind=1,space_id='space-b' WHERE local_id='rule-a'",[]).unwrap();
    // The synthetic target is unmapped. Never serialize its local ID or fall
    // back to the previous/default account owner.
    assert!(projected(&db, "rule-a").is_none());
    assert_eq!(pending(&db), before);
    db.execute(
        "INSERT INTO space_mappings VALUES(1,'space-b',CAST('account-b' AS BLOB),0,3)",
        [],
    )
    .unwrap();
    let changes: i64 = db
        .query_row("SELECT total_changes()", [], |r| r.get(0))
        .unwrap();
    let Some(wire::EntityKind::UrlRule(r)) = projected(&db, "rule-a").unwrap().kind else {
        panic!()
    };
    assert_eq!(wire::value(&r.target_space_uuid).str(), "account-b");
    assert_eq!(wire::value(&r.target_space_uuid).updated_at_ms, 90);
    assert_eq!(wire::value(&r.host).updated_at_ms, 100);
    assert_eq!(
        db.query_row("SELECT total_changes()", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        changes
    );
    assert_eq!(pending(&db), before);
}
