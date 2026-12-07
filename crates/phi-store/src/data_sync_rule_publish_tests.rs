use super::*;
use crate::data::sync::publish::{self, Preparation};
use phi_core::projection::Kind;

pub(super) fn drain(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> sync::Handle {
    let (profile, name) = metadata_tests::mapped(store);
    let known:bool=store.db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=6 AND identity=? AND server_payload IS NOT NULL)",[profile.as_bytes()],|r|r.get(0)).unwrap();
    let arrivals = if known {
        Vec::new()
    } else {
        vec![arrival(1, &metadata_tests::profile(&profile, &name, 100))]
    };
    let h = begin(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(b"rule-publish-drain", false, &arrivals),
    )
    .unwrap();
    h
}
fn response(j: &journal::Journal, version: u64) -> Vec<u8> {
    response_code(j, version, 1)
}
pub(super) fn response_code(j: &journal::Journal, version: u64, code: u64) -> Vec<u8> {
    let items: Vec<u8> = j
        .artifact
        .record()
        .entries
        .iter()
        .flat_map(|e| {
            let id = e
                .snapshot
                .base_server_id
                .clone()
                .unwrap_or_else(|| format!("server-{}", e.snapshot.key.tag().unwrap()));
            [
                vec![11],
                int(2, code),
                bytes(3, id.as_bytes()),
                int(6, version),
                vec![12],
            ]
            .concat()
        })
        .collect();
    [bytes(1, &items), int(4, 0), bytes(6, b"birthday")].concat()
}
pub(super) fn complete(
    store: &mut Store<'_, '_>,
    attempt: publish::Attempt,
    j: &journal::Journal,
    version: u64,
) -> Result<publish::Progress, Error> {
    let response = response(j, version);
    store.finish_sync_commit(
        attempt,
        HttpResponse {
            headers: &[],
            received: ReceivedAt {
                wall_ms: 0,
                monotonic_ms: store.sync_session.observed_time(),
            },
            status: 200,
            body: &response,
        },
    )
}
pub(super) fn issue(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
    base: u8,
) -> (publish::Attempt, journal::Journal) {
    let mut next = base;
    for _ in 0..128 {
        let op = OperationId::from_bytes([next; 16]);
        let p = match store
            .prepare_sync_next(store.token(), h, op, private)
            .unwrap()
        {
            Preparation::Ready(p) => p,
            Preparation::Blocked(publish::Block::MetadataPending) => continue,
            other => panic!("rule publisher did not produce work: {other:?}"),
        };
        let a = store.issue_sync_commit(store.token(), p, private).unwrap();
        // Recovery can return an older operation, so inspect its exact request.
        let body = a.body().to_vec();
        let batches = store
            .db
            .prepare("SELECT batch_uuid FROM prepared_batches WHERE status=1")
            .unwrap()
            .query_map([], |r| r.get::<_, Vec<u8>>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let j = batches
            .into_iter()
            .map(|b| {
                journal::read(&store.db, BatchId::from_bytes(b.try_into().unwrap()))
                    .unwrap()
                    .unwrap()
            })
            .find(|j| j.artifact.record().exact_request == body)
            .unwrap();
        if j.artifact.record().entries[0].snapshot.key.kind == Kind::Rule {
            return (a, j);
        }
        assert_eq!(
            j.artifact.record().entries[0].snapshot.key.kind,
            Kind::Settings
        );
        assert_eq!(
            complete(store, a, &j, 1).unwrap(),
            publish::Progress::Accepted
        );
        next = next.checked_add(1).unwrap();
    }
    panic!("no rule request")
}
pub(super) fn edit(store: &mut Store<'_, '_>, id: &LocalRuleId) {
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([235; 16]),
        expected_revision: None,
        command: Command::EditRules(rules::Request {
            edits: vec![rules::Edit {
                id: id.clone(),
                content: Some(Content {
                    host: "later.test".into(),
                    path: Some("/later".into()),
                    ask: false,
                }),
                target: None,
                index: None,
            }],
            ..Default::default()
        }),
    };
    store.execute_at(store.token(), &request, date()).unwrap();
}

#[test]
fn actual_rule_publication_acknowledges_only_the_sent_projection_after_later_edits() {
    for changed in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let id = local(&mut store);
        let h = drain(&mut store, &private, &proof);
        let (a, j) = issue(&mut store, &h, &private, 220);
        let sent = j.artifact.record().entries[0]
            .snapshot
            .projection
            .clone()
            .unwrap();
        if changed {
            edit(&mut store, &id);
        }
        assert_eq!(
            complete(&mut store, a, &j, 1).unwrap(),
            publish::Progress::Accepted
        );
        let (server,baseline,pending):(Vec<u8>,Vec<u8>,Option<Vec<u8>>)=store.db.query_row("SELECT server_payload,reconciled_payload,pending_outbound FROM entity_cursors WHERE kind=5",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!(server, sent);
        assert_eq!(baseline, sent);
        assert_eq!(pending.is_some(), changed);
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT pending_local_edit FROM url_rules WHERE local_id=?",
                    [id.as_str()],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap(),
            changed
        );
        if changed {
            assert_eq!(
                pending,
                Some(
                    crate::data::rules::projection::project(&store.db, id.as_str())
                        .unwrap()
                        .unwrap()
                        .encode()
                )
            );
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn actual_rule_unknown_request_reopens_and_retries_identical_bytes_before_new_intent() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = local(&mut store);
    let h = drain(&mut store, &private, &proof);
    let (a, old) = issue(&mut store, &h, &private, 220);
    let original = a.body().to_vec();
    edit(&mut store, &id);
    drop(a);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof);
    let (a, j) = issue(&mut store, &h, &private, 225);
    assert_eq!(a.body(), original);
    assert_eq!(j.artifact.record(), old.artifact.record());
    assert_eq!(j.attempt, 2);
    complete(&mut store, a, &j, 1).unwrap();
    assert!(
        store
            .db
            .query_row(
                "SELECT pending_local_edit FROM url_rules WHERE local_id=?",
                [id.as_str()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    let h = drain(&mut store, &private, &proof);
    let (a, j) = issue(&mut store, &h, &private, 230);
    assert_ne!(a.body(), original);
    complete(&mut store, a, &j, 2).unwrap();
    assert!(
        !store
            .db
            .query_row(
                "SELECT pending_local_edit FROM url_rules WHERE local_id=?",
                [id.as_str()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_ack_capture_checks_actual_order_and_nochange_pass_settles_only_current_units() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = local(&mut store);
    let h = drain(&mut store, &private, &proof);
    let (a, j) = issue(&mut store, &h, &private, 220);
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([234; 16]),
        expected_revision: None,
        command: Command::EditRules(rules::Request {
            creates: vec![rules::Create {
                content: Content {
                    host: "first.test".into(),
                    path: None,
                    ask: false,
                },
                target: Target::Incognito,
                index: Some(0),
            }],
            ..Default::default()
        }),
    };
    store.execute_at(store.token(), &request, date()).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT sort_order FROM url_rules WHERE local_id=?",
                [id.as_str()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    complete(&mut store, a, &j, 1).unwrap();
    assert!(
        store
            .db
            .query_row(
                "SELECT pending_local_edit FROM url_rules WHERE local_id=?",
                [id.as_str()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    let h = drain(&mut store, &private, &proof);
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([230; 16]),
                &private
            )
            .unwrap(),
        Preparation::Ready(_)
    ));
    assert!(
        !store
            .db
            .query_row(
                "SELECT pending_local_edit FROM url_rules WHERE local_id=?",
                [id.as_str()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_create_ack_after_local_deletion_preserves_the_delete_and_adopts_its_server_binding() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = local(&mut store);
    let h = drain(&mut store, &private, &proof);
    let (a, j) = issue(&mut store, &h, &private, 220);
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([234; 16]),
        expected_revision: None,
        command: Command::EditRules(rules::Request {
            deletes: vec![id.clone()],
            ..Default::default()
        }),
    };
    store.execute_at(store.token(), &request, date()).unwrap();
    let original: (Vec<u8>, i64) = store
        .db
        .query_row(
            "SELECT deleted_at,delete_decided_at FROM url_rules WHERE local_id=?",
            [id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    complete(&mut store, a, &j, 1).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT deleted_at,delete_decided_at FROM url_rules WHERE local_id=?",
                [id.as_str()],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?))
            )
            .unwrap(),
        original
    );
    assert!(store.db.query_row("SELECT pending_delete=1 AND deleted_before_publish=0 AND local_claim IS NULL AND server_id IS NOT NULL AND deleted_at_ms IS NULL FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_ack_row_cursor_capture_and_processed_response_reopen_atomically_after_each_fault() {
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
        let id = local(&mut store);
        let h = drain(&mut store, &private, &proof);
        let (a, j) = issue(&mut store, &h, &private, 220);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(complete(&mut store, a, &j, 1).is_err(), "{failure:?}");
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let pending: bool = store
            .db
            .query_row(
                "SELECT pending_local_edit FROM url_rules WHERE local_id=?",
                [id.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        let restored = journal::read(&store.db, j.artifact.record().context.batch)
            .unwrap()
            .unwrap();
        assert_eq!(restored.artifact.record(), j.artifact.record());
        if failure == Failure::Commit {
            assert!(!pending);
            assert_eq!(restored.status, journal::Status::Processed);
        } else {
            assert!(pending);
            assert_eq!(restored.status, journal::Status::OutcomeUnknown);
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn malformed_rule_publication_capture_refuses_dispatch_and_mount_without_repair() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    local(&mut store);
    let h = drain(&mut store, &private, &proof);
    let (a, j) = issue(&mut store, &h, &private, 220);
    store.fail_sync_commit(a).unwrap();
    let h = drain(&mut store, &private, &proof);
    let Preparation::Ready(prepared) = store
        .prepare_sync_next(
            store.token(),
            &h,
            OperationId::from_bytes([230; 16]),
            &private,
        )
        .unwrap()
    else {
        panic!()
    };
    store
        .db
        .execute(
            "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=15",
            [],
        )
        .unwrap();
    assert!(
        store
            .issue_sync_commit(store.token(), prepared, &private)
            .is_err()
    );
    assert_eq!(
        journal::read(&store.db, j.artifact.record().context.batch)
            .unwrap()
            .unwrap()
            .attempt,
        1
    );
    let before = f.scan();
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_err());
    assert_eq!(f.scan(), before);
}

#[test]
fn rule_reservation_and_clearing_capture_share_every_prepare_commit_boundary() {
    for failure in [
        Failure::SyncPrepared(0),
        Failure::SyncPrepared(1),
        Failure::SyncRuleCapture,
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        local(&mut store);
        let h = drain(&mut store, &private, &proof);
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
            Kind::Settings
        );
        complete(&mut store, a, &settings, 1).unwrap();
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store
                .prepare_sync_next(
                    store.token(),
                    &h,
                    OperationId::from_bytes([221; 16]),
                    &private
                )
                .is_err(),
            "{failure:?}"
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let captures: i64 = store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=15",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let batch = journal::read(&store.db, BatchId::from_bytes([221; 16])).unwrap();
        if failure == Failure::Commit {
            assert_eq!(captures, 1);
            assert_eq!(batch.unwrap().status, journal::Status::Prepared);
        } else {
            assert_eq!(captures, 0);
            assert!(batch.is_none());
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn completed_rule_publication_capture_survives_confirmed_account_cleanup_as_history_only() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = local(&mut store);
    let h = drain(&mut store, &private, &proof);
    let (a, j) = issue(&mut store, &h, &private, 220);
    complete(&mut store, a, &j, 1).unwrap();
    let old: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=15",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let operation = OperationId::from_bytes([233; 16]);
    store
        .stage_sync_cleanup(
            store.token(),
            operation,
            OperationId::from_bytes([191; 16]),
            cleanup::Mode::Reconfigure,
        )
        .unwrap();
    cleanup_tests::quiesce(&mut store, operation);
    store
        .retire_local_sync_metadata(store.token(), operation)
        .unwrap();
    assert!(
        journal::read(&store.db, j.artifact.record().context.batch)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=15",
                [],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        old
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT host FROM url_rules WHERE local_id=?",
                [id.as_str()],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "example.test"
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_ack_cannot_clear_a_same_millisecond_revert_with_newer_logical_intent() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = local(&mut store);
    let h = drain(&mut store, &private, &proof);
    let (a, j) = issue(&mut store, &h, &private, 220);
    for (operation, ask) in [(234, false), (235, true)] {
        let request = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([operation; 16]),
            expected_revision: None,
            command: Command::EditRules(rules::Request {
                edits: vec![rules::Edit {
                    id: id.clone(),
                    content: Some(Content {
                        host: "example.test".into(),
                        path: Some("/".into()),
                        ask,
                    }),
                    target: None,
                    index: None,
                }],
                ..Default::default()
            }),
        };
        store.execute_at(store.token(), &request, date()).unwrap();
    }
    complete(&mut store, a, &j, 1).unwrap();
    assert!(
        store
            .db
            .query_row(
                "SELECT pending_local_edit FROM url_rules WHERE local_id=?",
                [id.as_str()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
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
    let h = drain(&mut store, &private, &proof);
    let (a, j) = issue(&mut store, &h, &private, 225);
    complete(&mut store, a, &j, 2).unwrap();
    assert!(
        !store
            .db
            .query_row(
                "SELECT pending_local_edit FROM url_rules WHERE local_id=?",
                [id.as_str()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn a_newer_live_rule_pull_permanently_fences_an_uncertain_versioned_request() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = local(&mut store);
    let h = drain(&mut store, &private, &proof);
    let (a, j) = issue(&mut store, &h, &private, 220);
    complete(&mut store, a, &j, 1).unwrap();
    edit(&mut store, &id);
    let h = drain(&mut store, &private, &proof);
    let (a, j) = issue(&mut store, &h, &private, 225);
    store.fail_sync_commit(a).unwrap();
    let remote = j.artifact.record().entries[0]
        .snapshot
        .projection
        .clone()
        .unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"version-fence", false, &[arrival(2, &remote)]),
    )
    .unwrap();
    let after = journal::read(&store.db, j.artifact.record().context.batch)
        .unwrap()
        .unwrap();
    assert_eq!(after.artifact.record(), j.artifact.record());
    assert_eq!(after.status, journal::Status::SupersededByPull);
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([230; 16]),
                &private
            )
            .unwrap(),
        Preparation::NoChange
    ));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_publication_enforces_25_entry_requests_and_250_entry_round_budget() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([234; 16]),
        expected_revision: None,
        command: Command::EditRules(rules::Request {
            creates: (0..251)
                .map(|i| rules::Create {
                    content: Content {
                        host: format!("rule-{i}.test"),
                        path: None,
                        ask: false,
                    },
                    target: Target::Incognito,
                    index: None,
                })
                .collect(),
            ..Default::default()
        }),
    };
    store.execute_at(store.token(), &request, date()).unwrap();
    let h = drain(&mut store, &private, &proof);
    for i in 0..10 {
        let (a, j) = issue(&mut store, &h, &private, 150 + i * 2);
        assert_eq!(j.artifact.record().entries.len(), 25);
        complete(&mut store, a, &j, 1).unwrap();
    }
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([180; 16]),
                &private
            )
            .unwrap(),
        Preparation::NoChange
    ));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM url_rules WHERE pending_local_edit=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof);
    let (a, j) = issue(&mut store, &h, &private, 180);
    assert_eq!(j.artifact.record().entries.len(), 1);
    complete(&mut store, a, &j, 1).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM url_rules WHERE pending_local_edit=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
}

#[test]
fn rule_split_children_inherit_original_clearing_capture_and_keep_later_content() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let first = local(&mut store);
    local_rule(&mut store, 238, "second.test");
    let h = drain(&mut store, &private, &proof);
    let (a, root) = issue(&mut store, &h, &private, 220);
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../compatibility/sync-transport.json")).unwrap();
    let rejection = serde_json::to_vec(
        &fixture["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["case"] == "gzip-over")
            .unwrap()["response"],
    )
    .unwrap();
    assert_eq!(
        store
            .finish_sync_commit(
                a,
                HttpResponse {
                    headers: &[],
                    received: ReceivedAt::default(),
                    status: 413,
                    body: &rejection
                }
            )
            .unwrap(),
        publish::Progress::RetryLater
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof);
    for op in [225, 230] {
        let (a, j) = issue(&mut store, &h, &private, op);
        assert_eq!(
            j.artifact.record().context.parent,
            Some(root.artifact.record().context.batch)
        );
        assert_eq!(j.artifact.record().entries.len(), 1);
        if j.artifact.record().entries[0]
            .snapshot
            .local_claim
            .as_deref()
            == Some(first.as_str())
        {
            edit(&mut store, &first);
        }
        complete(&mut store, a, &j, 1).unwrap();
    }
    assert!(
        store
            .db
            .query_row(
                "SELECT pending_local_edit FROM url_rules WHERE local_id=?",
                [first.as_str()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=15",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_conflict_harvest_replays_and_retries_current_intent_against_the_real_server_base() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = local(&mut store);
    let h = drain(&mut store, &private, &proof);
    let (a, j) = issue(&mut store, &h, &private, 220);
    let response = response_code(&j, 7, 2);
    assert_eq!(
        store
            .finish_sync_commit(
                a,
                HttpResponse {
                    headers: &[],
                    received: ReceivedAt::default(),
                    status: 200,
                    body: &response
                }
            )
            .unwrap(),
        publish::Progress::PullRequired
    );
    assert!(
        store
            .sync_state(store.token())
            .unwrap()
            .unwrap()
            .replay_in_progress
    );
    assert!(store.db.query_row("SELECT server_payload IS NULL AND server_version=7 FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
    let identity =
        String::from_utf8(j.artifact.record().entries[0].snapshot.key.identity.clone()).unwrap();
    let remote = rule(&identity, "incognito-space", "example.test", false, 10);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"conflict-replay", false, &[arrival(7, &remote)]),
    )
    .unwrap();
    let (a, j) = issue(&mut store, &h, &private, 225);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.base_server_version,
        7
    );
    assert_eq!(
        j.artifact.record().entries[0]
            .snapshot
            .local_claim
            .as_deref(),
        Some(id.as_str())
    );
    complete(&mut store, a, &j, 8).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn three_invalid_rule_creates_stay_bounded_across_restart_and_remote_convergence_clears_diagnostic()
{
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, mut proof) = paired(&mut store);
    let id = local(&mut store);
    for index in 0..3 {
        let h = drain(&mut store, &private, &proof);
        let (a, j) = issue(&mut store, &h, &private, 150 + index * 2);
        let response = response_code(&j, 0, 4);
        let progress = store
            .finish_sync_commit(
                a,
                HttpResponse {
                    headers: &[],
                    received: ReceivedAt::default(),
                    status: 200,
                    body: &response,
                },
            )
            .unwrap();
        assert_eq!(
            progress,
            if index == 2 {
                publish::Progress::Blocked(publish::Block::RepairRequired)
            } else {
                publish::Progress::RetryLater
            }
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT rejection_count FROM live_rejections WHERE kind=5",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            i64::from(index) + 1
        );
        drop(store);
        store = Store::open(&mut control, &f.path).unwrap();
        proof = fresh(&mut store, &private);
    }
    let h = drain(&mut store, &private, &proof);
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([180; 16]),
                &private
            )
            .unwrap(),
        Preparation::Blocked(publish::Block::RepairRequired)
    ));
    let current = crate::data::rules::projection::project(&store.db, id.as_str())
        .unwrap()
        .unwrap()
        .encode();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"peer-converged", false, &[arrival(10, &current)]),
    )
    .unwrap();
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([181; 16]),
                &private
            )
            .unwrap(),
        Preparation::NoChange
    ));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM live_rejections WHERE kind=5",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
