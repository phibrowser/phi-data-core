use super::*;
use crate::data::sync::publish;
use phi_core::wire::commits;

use super::super::replica_harness::*;

fn create(store: &mut Store<'_, '_>, ops: &mut Operations, ask: bool, wall: i64) -> LocalRuleId {
    let request = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command: Command::EditRules(rules::Request {
            creates: vec![rules::Create {
                content: Content {
                    host: "duplicate.test".into(),
                    path: Some("/".into()),
                    ask,
                },
                target: Target::Incognito,
                index: None,
            }],
            ..Default::default()
        }),
    };
    let Outcome::RulesCreated { ids, .. } = store
        .execute_at(
            store.token(),
            &request,
            LocalTimestamp::from_unix_milliseconds(wall),
        )
        .unwrap()
    else {
        panic!()
    };
    ids[0].clone()
}
fn identity(store: &Store<'_, '_>, local: &LocalRuleId) -> String {
    let id: Vec<u8> = store
        .db
        .query_row(
            "SELECT sync_uuid FROM url_rules WHERE local_id=?",
            [local.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    String::from_utf8(id).unwrap()
}
fn live(store: &Store<'_, '_>) -> Vec<PhiEntity> {
    store
        .db
        .prepare("SELECT local_id FROM url_rules WHERE deleted_at IS NULL ORDER BY sync_uuid")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|id| {
            crate::data::rules::projection::project(&store.db, &id.unwrap())
                .unwrap()
                .unwrap()
        })
        .collect()
}
fn converged(
    a: &Store<'_, '_>,
    b: &Store<'_, '_>,
    server: &Service,
    expected: &str,
    ask: bool,
    stamp: i64,
) {
    let rows = live(a);
    assert_eq!(rows.len(), 1);
    assert_eq!(live(b), rows);
    assert_eq!(server.rules(), rows);
    let Some(EntityKind::UrlRule(r)) = &rows[0].kind else {
        panic!()
    };
    assert_eq!(r.rule_uuid, expected);
    assert_eq!(wire::value(&r.ask).flag(), ask);
    assert_eq!(wire::value(&r.host).updated_at_ms, stamp);
    for db in [&a.db, &b.db] {
        assert!(!db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=5 AND (pending_outbound IS NOT NULL OR pending_inbound IS NOT NULL OR pending_delete<>0))", [], |r| r.get::<_,bool>(0)).unwrap());
        assert!(!db.query_row("SELECT EXISTS(SELECT 1 FROM url_rules WHERE deleted_at IS NULL AND pending_local_edit<>0)", [], |r| r.get::<_,bool>(0)).unwrap());
        assert!(
            !db.query_row(
                "SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE status IN (0,1))",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
        );
    }
}

#[test]
fn rule_two_replicas_adopt_an_unsent_duplicate_without_tombstoning_its_old_identity() {
    for limit in [1, 25] {
        let fa = Fixture::new_replica("account", [71; 16]);
        let fb = Fixture::new_replica("account", [72; 16]);
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let ka = initialize(&mut a, 101);
        let kb = initialize(&mut b, 102);
        assert_ne!(ka.public_key().unwrap().id(), kb.public_key().unwrap().id());
        let mut server = Service::default();
        server.seed_profile(&a);
        let mut ops = Operations::default();
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        let ia = create(&mut a, &mut ops, true, 1_000_000);
        let ib = create(&mut b, &mut ops, false, 1_000_001);
        let published = identity(&a, &ia);
        let discarded = identity(&b, &ib);
        assert_ne!(published, discarded);
        round(&mut a, &ka, &mut server, &mut ops, limit);
        pull(&mut b, &kb, &server, limit);
        assert_eq!(
            identity(&b, &ib),
            published,
            "M1 keeps the local row while adopting the known remote identity"
        );
        assert_eq!(count(&b), 1);
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        converged(&a, &b, &server, &published, false, 1_000_001);
        assert_eq!(
            server
                .rows
                .values()
                .filter(|r| r.kind == commits::Kind::UrlRule)
                .count(),
            1
        );
        assert!(
            !b.db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=5 AND identity=?)",
                    [discarded.as_bytes()],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap()
        );
        drop(a);
        drop(b);
        let a = Store::open(&mut ca, &fa.path).unwrap();
        let b = Store::open(&mut cb, &fb.path).unwrap();
        converged(&a, &b, &server, &published, false, 1_000_001);
    }
}

#[test]
fn rule_two_replicas_recover_a_lost_create_ack_then_reduce_equal_stamp_duplicates() {
    for reverse in [false, true] {
        let fa = Fixture::new_replica("account", [71; 16]);
        let fb = Fixture::new_replica("account", [72; 16]);
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let ka = initialize(&mut a, 101);
        let kb = initialize(&mut b, 102);
        let mut server = Service::default();
        server.seed_profile(&a);
        let mut ops = Operations::default();
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 1);
        let ia = create(&mut a, &mut ops, true, 1_000_000);
        let ib = create(&mut b, &mut ops, false, 1_000_000);
        let ua = identity(&a, &ia);
        let ub = identity(&b, &ib);
        assert_ne!(ua, ub);
        let ha = pull(&mut a, &ka, &server, 1);
        let hb = pull(&mut b, &kb, &server, 1);
        let aa = next(&mut a, &ha, &ka, &mut ops).unwrap();
        let ab = next(&mut b, &hb, &kb, &mut ops).unwrap();
        let exact = aa.body().to_vec();
        assert_eq!(
            commits::Request::restore(&exact).unwrap().entries()[0].kind,
            commits::Kind::UrlRule
        );
        if reverse {
            server.commit(aa.device_id(), aa.body());
        }
        let reply = server.commit(ab.device_id(), ab.body());
        assert_eq!(accept(&mut b, ab, &reply), publish::Progress::Accepted);
        if !reverse {
            server.commit(aa.device_id(), aa.body());
        }
        let version = server
            .rows
            .values()
            .find(|r| {
                r.kind == commits::Kind::UrlRule
                    && !r.deleted
                    && r.tag
                        == EntityKey::from_payload(&live(&a)[0].encode())
                            .unwrap()
                            .tag()
                            .unwrap()
            })
            .unwrap()
            .version;
        drop(aa);
        drop(a);
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let ha = pull(&mut a, &ka, &server, 1);
        assert_eq!(
            identity(&a, &ia),
            ua,
            "an unknown create is not an unsent M1 candidate"
        );
        let retry = next(&mut a, &ha, &ka, &mut ops).unwrap();
        assert_eq!(retry.body(), exact);
        let reply = server.commit(retry.device_id(), retry.body());
        let response = &server.deliveries.last().unwrap().replies[0];
        assert_eq!(
            server.deliveries.last().unwrap().device,
            ka.public_key().unwrap().id()
        );
        assert_eq!(server.deliveries.last().unwrap().body, exact);
        assert_eq!(
            (response.code, response.version),
            (1, version),
            "byte-identical creates do not advance the service row"
        );
        assert_eq!(accept(&mut a, retry, &reply), publish::Progress::Accepted);
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 1);
        let survivor = ua.min(ub.clone());
        let ask = survivor == ub; // Equal content stamps choose the greatest native identity.
        converged(&a, &b, &server, &survivor, ask, 1_000_000);
        let rules: Vec<_> = server
            .rows
            .values()
            .filter(|r| r.kind == commits::Kind::UrlRule)
            .collect();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules.iter().filter(|r| r.deleted).count(), 1);
        drop(a);
        drop(b);
        let a = Store::open(&mut ca, &fa.path).unwrap();
        let b = Store::open(&mut cb, &fb.path).unwrap();
        converged(&a, &b, &server, &survivor, ask, 1_000_000);
    }
}

fn edit(
    store: &mut Store<'_, '_>,
    ops: &mut Operations,
    local: &LocalRuleId,
    host: &str,
    wall: i64,
) {
    let request = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command: Command::EditRules(rules::Request {
            edits: vec![rules::Edit {
                id: local.clone(),
                content: Some(Content {
                    host: host.into(),
                    path: Some("/".into()),
                    ask: false,
                }),
                target: None,
                index: None,
            }],
            ..Default::default()
        }),
    };
    store
        .execute_at(
            store.token(),
            &request,
            LocalTimestamp::from_unix_milliseconds(wall),
        )
        .unwrap();
}

#[test]
fn rule_two_replicas_keep_later_edits_when_an_unknown_update_arrives_around_the_recovery_pull() {
    for arrives_before_pull in [false, true] {
        let fa = Fixture::new_replica("account", [71; 16]);
        let fb = Fixture::new_replica("account", [72; 16]);
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let ka = initialize(&mut a, 101);
        let kb = initialize(&mut b, 102);
        let mut server = Service::default();
        server.seed_profile(&a);
        let mut ops = Operations::default();
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 1);
        let id = create(&mut a, &mut ops, true, 1_000_000);
        let uuid = identity(&a, &id);
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 1);
        edit(&mut a, &mut ops, &id, "sent.test", 2_000_000);
        let ha = pull(&mut a, &ka, &server, 1);
        let abandoned = next(&mut a, &ha, &ka, &mut ops).unwrap();
        let exact = abandoned.body().to_vec();
        let sent = commits::Request::restore(&exact).unwrap();
        assert!(sent.entries()[0].base_version > 0);
        edit(&mut a, &mut ops, &id, "after-loss.test", 3_000_000);
        drop(a);
        let mut late_response =
            arrives_before_pull.then(|| server.commit(abandoned.device_id(), &exact));
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let ha = pull(&mut a, &ka, &server, 1);
        let retry = next(&mut a, &ha, &ka, &mut ops).unwrap();
        if arrives_before_pull {
            assert_ne!(
                retry.body(),
                exact,
                "a newer versioned arrival fences the stale CAS without inventing an ACK"
            );
        } else {
            assert_eq!(retry.body(), exact);
            // The abandoned transport reaches the server after the recovery pull.
            // Retrying its exact body now gets a CAS conflict, not a cached ACK.
            late_response = Some(server.commit(abandoned.device_id(), &exact));
        }
        let response = server.commit(retry.device_id(), retry.body());
        assert_eq!(
            server.deliveries.last().unwrap().replies[0].code,
            if arrives_before_pull { 1 } else { 2 }
        );
        let progress = accept(&mut a, retry, &response);
        assert_eq!(
            progress,
            if arrives_before_pull {
                publish::Progress::Accepted
            } else {
                publish::Progress::PullRequired
            }
        );
        if !arrives_before_pull {
            pull_remaining(&mut a, &ha, &ka, &server, 1);
        }
        // A completion on the old mount can neither consume the new round nor
        // clear the edit made after its original capture.
        let before = fa.scan();
        assert!(matches!(
            a.finish_sync_commit(
                abandoned,
                HttpResponse {
                    headers: &[],
                    received: ReceivedAt {
                        wall_ms: 1000,
                        monotonic_ms: a.sync_session.observed_time()
                    },
                    status: 200,
                    body: late_response.as_deref().unwrap(),
                }
            ),
            Err(Error::StaleSession)
        ));
        assert_eq!(fa.scan(), before);
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 1);
        converged(&a, &b, &server, &uuid, false, 3_000_000);
        let Some(EntityKind::UrlRule(r)) = &live(&a)[0].kind else {
            panic!()
        };
        assert_eq!(wire::value(&r.host).str(), "after-loss.test");
        assert_eq!(wire::value(&r.target_space_uuid).updated_at_ms, 1_000_000);
        assert_eq!(wire::value(&r.rank).updated_at_ms, 1_000_000);
        assert_eq!(
            server
                .rows
                .values()
                .filter(|r| r.kind == commits::Kind::UrlRule)
                .count(),
            1
        );
        drop(a);
        drop(b);
        let a = Store::open(&mut ca, &fa.path).unwrap();
        let b = Store::open(&mut cb, &fb.path).unwrap();
        converged(&a, &b, &server, &uuid, false, 3_000_000);
    }
}

fn published_duplicates(
    a: &mut Store<'_, '_>,
    ka: &DevicePrivateKey,
    b: &mut Store<'_, '_>,
    kb: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
) -> (String, String) {
    let ia = create(a, ops, true, 1_000_000);
    let ib = create(b, ops, true, 1_000_000);
    let ua = identity(a, &ia);
    let ub = identity(b, &ib);
    let ha = pull(a, ka, server, 25);
    let hb = pull(b, kb, server, 25);
    let aa = next(a, &ha, ka, ops).unwrap();
    let ab = next(b, &hb, kb, ops).unwrap();
    for body in [aa.body(), ab.body()] {
        assert_eq!(
            commits::Request::restore(body).unwrap().entries()[0].kind,
            commits::Kind::UrlRule
        );
    }
    let ack_a = server.commit(aa.device_id(), aa.body());
    let ack_b = server.commit(ab.device_id(), ab.body());
    assert_eq!(accept(a, aa, &ack_a), publish::Progress::Accepted);
    assert_eq!(accept(b, ab, &ack_b), publish::Progress::Accepted);
    pull(a, ka, server, 25);
    pull(b, kb, server, 25);
    assert_eq!(count(a), 2);
    assert_eq!(count(b), 2);
    if ua < ub { (ua, ub) } else { (ub, ua) }
}

#[test]
fn rule_two_replicas_transfer_an_offline_loser_edit_after_remote_duplicate_deletion() {
    for busy in [false, true] {
        let fa = Fixture::new_replica("account", [71; 16]);
        let fb = Fixture::new_replica("account", [72; 16]);
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let ka = initialize(&mut a, 101);
        let kb = initialize(&mut b, 102);
        let mut server = Service::default();
        server.seed_profile(&a);
        let mut ops = Operations::default();
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
        let (survivor, loser) =
            published_duplicates(&mut a, &ka, &mut b, &kb, &mut server, &mut ops);
        let local_survivor = deletion::row(&b, &survivor);
        let local_loser = deletion::row(&b, &loser);
        if busy {
            edit(&mut b, &mut ops, &local_survivor, "busy.test", 1_500_000);
        }
        let request = Request {
            store: b.token.store,
            operation: ops.next(),
            expected_revision: None,
            command: Command::EditRules(rules::Request {
                edits: vec![rules::Edit {
                    id: local_loser.clone(),
                    content: Some(Content {
                        host: "offline-loser.test".into(),
                        path: Some("/changed".into()),
                        ask: false,
                    }),
                    target: None,
                    index: None,
                }],
                ..Default::default()
            }),
        };
        b.execute_at(
            b.token(),
            &request,
            LocalTimestamp::from_unix_milliseconds(2_000_000),
        )
        .unwrap();
        // A collapses its now-quiescent duplicates and publishes a real tombstone.
        round(&mut a, &ka, &mut server, &mut ops, 25);
        assert_eq!(count(&a), 1);
        assert_eq!(
            server
                .rows
                .values()
                .filter(|r| r.kind == commits::Kind::UrlRule && r.deleted)
                .count(),
            1
        );
        pull(&mut b, &kb, &server, 1);
        assert_eq!(count(&b), if busy { 2 } else { 1 });
        assert_eq!(identity(&b, &local_survivor), survivor);
        if busy {
            assert!(b.db.query_row("SELECT pending_tombstone=1 AND server_payload IS NOT NULL FROM entity_cursors WHERE kind=5 AND identity=?", [loser.as_bytes()], |r|r.get::<_,bool>(0)).unwrap());
            assert_eq!(identity(&b, &local_loser), loser);
        }
        drop(b);
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 1);
        converged(&a, &b, &server, &survivor, false, 2_000_000);
        assert_eq!(deletion::row(&b, &survivor), local_survivor);
        assert!(
            !b.db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM url_rules WHERE local_id=?)",
                    [local_loser.as_str()],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap()
        );
        let Some(EntityKind::UrlRule(r)) = &live(&a)[0].kind else {
            panic!()
        };
        assert_eq!(wire::value(&r.host).str(), "offline-loser.test");
        assert_eq!(wire::value(&r.path_prefix).str(), "/changed");
        assert_eq!(wire::value(&r.target_space_uuid).str(), "incognito-space");
        assert_eq!(wire::value(&r.target_space_uuid).updated_at_ms, 1_000_000);
        assert_eq!(wire::value(&r.rank).updated_at_ms, 1_000_000);
        drop(a);
        drop(b);
        let a = Store::open(&mut ca, &fa.path).unwrap();
        let b = Store::open(&mut cb, &fb.path).unwrap();
        converged(&a, &b, &server, &survivor, false, 2_000_000);
    }
}

#[test]
fn rule_two_replicas_transfer_a_peer_update_into_the_survivor_of_an_unpublished_collapse() {
    for (busy, fault) in [
        (false, None),
        (true, None),
        (true, Some(Failure::Row)),
        (true, Some(Failure::Sequence)),
        (true, Some(Failure::Commit)),
    ] {
        let fa = Fixture::new_replica("account", [71; 16]);
        let fb = Fixture::new_replica("account", [72; 16]);
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let ka = initialize(&mut a, 101);
        let kb = initialize(&mut b, 102);
        let mut server = Service::default();
        server.seed_profile(&a);
        let mut ops = Operations::default();
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
        let (survivor, loser) =
            published_duplicates(&mut a, &ka, &mut b, &kb, &mut server, &mut ops);
        pull(&mut a, &ka, &server, 25);
        assert_eq!(count(&a), 1);
        assert_eq!(count(&b), 2);
        let local_survivor = deletion::row(&a, &survivor);
        let local_loser = deletion::row(&a, &loser);
        let decision: (i64, Vec<u8>) =
            a.db.query_row(
                "SELECT delete_decided_at,deleted_at FROM url_rules WHERE local_id=?",
                [local_loser.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let old:(Vec<u8>,Vec<u8>)=a.db.query_row("SELECT server_payload,reconciled_payload FROM entity_cursors WHERE kind=5 AND identity=?", [loser.as_bytes()], |r|Ok((r.get(0)?,r.get(1)?))).unwrap();
        if busy {
            edit(&mut a, &mut ops, &local_survivor, "busy.test", 1_500_000);
        }
        let peer_loser = deletion::row(&b, &loser);
        edit(&mut b, &mut ops, &peer_loser, "peer-edit.test", 2_000_000);
        round(&mut b, &kb, &mut server, &mut ops, 25);
        assert_eq!(
            server.rules().len(),
            2,
            "the collapsed source has not yet published its deletion"
        );
        if let Some(fault) = fault {
            let proof = fresh(&mut a, &ka);
            let h = begin(&mut a, &ka, &proof);
            let attempt = a.issue_sync_pull(a.token(), &h).unwrap();
            let response = server.pull(attempt.body(), 1);
            let before = fa.scan();
            a.failure = Some(fault);
            assert!(
                a.finish_sync_pull(
                    attempt,
                    HttpResponse {
                        headers: &[],
                        received: ReceivedAt {
                            wall_ms: 1000,
                            monotonic_ms: a.sync_session.observed_time()
                        },
                        status: 200,
                        body: &response,
                    },
                    &ka
                )
                .is_err()
            );
            if fault == Failure::Commit {
                assert!(a.fenced);
                assert_ne!(fa.scan(), before);
            } else {
                assert_eq!(fa.scan(), before);
            }
            drop(a);
            a = Store::open(&mut ca, &fa.path).unwrap();
        }
        pull(&mut a, &ka, &server, 1);
        assert_eq!(count(&a), 1);
        assert_eq!(
            a.db.query_row(
                "SELECT delete_decided_at,deleted_at FROM url_rules WHERE local_id=?",
                [local_loser.as_str()],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))
            )
            .unwrap(),
            decision
        );
        assert_eq!(a.db.query_row("SELECT server_payload,reconciled_payload FROM entity_cursors WHERE kind=5 AND identity=?",[loser.as_bytes()],|r|Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,Vec<u8>>(1)?))).unwrap(),old);
        assert_eq!(a.db.query_row("SELECT pending_inbound IS NOT NULL FROM entity_cursors WHERE kind=5 AND identity=?",[loser.as_bytes()],|r|r.get::<_,bool>(0)).unwrap(),busy);
        drop(a);
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        assert_eq!(
            a.db.query_row(
                "SELECT delete_decided_at,deleted_at FROM url_rules WHERE local_id=?",
                [local_loser.as_str()],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))
            )
            .unwrap(),
            decision
        );
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 1);
        converged(&a, &b, &server, &survivor, false, 2_000_000);
        assert_eq!(deletion::row(&a, &survivor), local_survivor);
        // The subsequent real tombstone echo consumes the soft row. Beta itself
        // preserved its decision, dates and carriers up to actual publication.
        assert!(
            !a.db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM url_rules WHERE local_id=?)",
                    [local_loser.as_str()],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap()
        );
        assert!(a.db.query_row("SELECT deleted_at_ms IS NOT NULL AND pending_delete=0 AND pending_tombstone=0 FROM entity_cursors WHERE kind=5 AND identity=?",[loser.as_bytes()],|r|r.get::<_,bool>(0)).unwrap());
        let Some(EntityKind::UrlRule(r)) = &live(&a)[0].kind else {
            panic!()
        };
        assert_eq!(wire::value(&r.host).str(), "peer-edit.test");
        assert_eq!(wire::value(&r.target_space_uuid).updated_at_ms, 1_000_000);
        assert_eq!(wire::value(&r.rank).updated_at_ms, 1_000_000);
        assert_eq!(
            server
                .rows
                .values()
                .filter(|r| r.kind == commits::Kind::UrlRule && r.deleted)
                .count(),
            1
        );
        drop(a);
        drop(b);
        let a = Store::open(&mut ca, &fa.path).unwrap();
        let b = Store::open(&mut cb, &fb.path).unwrap();
        converged(&a, &b, &server, &survivor, false, 2_000_000);
    }
}
