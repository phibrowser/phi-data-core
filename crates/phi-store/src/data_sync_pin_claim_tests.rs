//! First Pin claims must reserve identity and exact transport atomically.
use super::*;
use phi_core::{
    bookmarks::creation::UrlInput,
    pins::{Create, NewPin, Owner},
};

fn create_pair(store: &mut Store<'_, '_>) -> Vec<LocalTabId> {
    create(store, 2, true, 230)
}
pub(super) fn create(
    store: &mut Store<'_, '_>,
    count: usize,
    pair: bool,
    operation: u8,
) -> Vec<LocalTabId> {
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([operation; 16]),
        expected_revision: None,
        command: Command::CreatePins(Create {
            owner: Owner::App,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            entries: (0..count)
                .map(|n| NewPin {
                    panes: Vec::new(),
                    title: format!("new pin {n}"),
                    url: UrlInput::Serialized(format!("https://new-pin.test/{n}")),
                    partner: pair.then(|| 1 - n),
                    layout: pair.then(|| "horizontal".into()),
                })
                .collect(),
            index: Some(0),
        }),
    };
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &request, date()).unwrap()
    else {
        panic!()
    };
    ids
}

pub(super) fn settle_empty(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
) {
    for operation in 180..200 {
        let prepared = match store
            .prepare_sync_next(
                store.token(),
                h,
                OperationId::from_bytes([operation; 16]),
                private,
            )
            .unwrap()
        {
            Preparation::Ready(p) => p,
            Preparation::Blocked(publish::Block::MetadataPending) => continue,
            Preparation::NoChange => return,
            other => panic!("unexpected setup: {other:?}"),
        };
        let a = store
            .issue_sync_commit(store.token(), prepared, private)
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
        assert_ne!(j.artifact.record().entries[0].snapshot.key.kind, Kind::Pin);
        complete(store, a, &j, 2, 1).unwrap();
    }
    panic!("setup did not settle")
}

#[test]
fn first_pin_claims_and_exact_request_are_atomic_at_all_reservation_boundaries() {
    for failure in [
        Failure::SyncPinClaim(0),
        Failure::SyncPinClaim(1),
        Failure::SyncPrepared(0),
        Failure::SyncPrepared(1),
        Failure::SyncPrepared(2),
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
        let h = drain(&mut store, &private, &proof, &[]);
        settle_empty(&mut store, &h, &private);
        create_pair(&mut store);
        let h = drain(&mut store, &private, &proof, &[]);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store
                .prepare_sync_next(
                    store.token(),
                    &h,
                    OperationId::from_bytes([210; 16]),
                    &private
                )
                .is_err(),
            "{failure:?}"
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let count: i64 = store
            .db
            .query_row(
                "SELECT count(*) FROM entity_cursors WHERE kind=4",
                [],
                |r| r.get(0),
            )
            .unwrap();
        if failure == Failure::Commit {
            assert_eq!(count, 2);
            assert!(f.scan().storage_commit_sequence() > before.storage_commit_sequence());
        } else {
            assert_eq!(count, 0);
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        let proof = fresh(&mut store, &private);
        let h = drain(&mut store, &private, &proof, &[]);
        let (a, j) = issue(&mut store, &h, &private, 220);
        assert_eq!(j.artifact.record().entries.len(), 2);
        complete(&mut store, a, &j, 1, 1).unwrap();
        assert_eq!(store.db.query_row("SELECT count(*) FROM entity_cursors WHERE kind=4 AND server_version=1 AND server_payload IS NOT NULL",[],|r|r.get::<_,i64>(0)).unwrap(),2);
    }
}

#[test]
fn first_pin_conflict_does_not_adopt_an_unproved_remote_variant() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let ids = create(&mut store, 1, false, 230);
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, j) = issue(&mut store, &h, &private, 210);
    let sent = &j.artifact.record().entries[0].snapshot;
    complete(&mut store, a, &j, 7, 2).unwrap();
    let actual = Key::decode(&sent.key.identity).unwrap();
    assert!(store.db.query_row("SELECT server_id IS NULL AND server_version=0 AND server_payload IS NULL AND reconciled_payload IS NULL AND pending_outbound=? FROM entity_cursors WHERE kind=4 AND identity=?",params![sent.projection,sent.key.identity],|r|r.get::<_,bool>(0)).unwrap());
    let remote = pin(actual.lineage(), "", "V", 100);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"unproved-first-claim", false, &[arrival(7, &remote)]),
    )
    .unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT title FROM tab_rows WHERE local_id=?",
                [ids[0].as_str()],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "new pin 0"
    );
    assert!(store.db.query_row("SELECT server_id IS NULL AND server_payload IS NULL AND reconciled_payload IS NULL FROM entity_cursors WHERE kind=4 AND identity=?",[&sent.key.identity],|r|r.get::<_,bool>(0)).unwrap());
    assert!(store.db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=? AND server_version=7)",[sent.key.tag().unwrap()],|r|r.get::<_,bool>(0)).unwrap());
    // A held component must not prevent unrelated local publication.
    let independent = create(&mut store, 1, false, 231);
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, next) = issue(&mut store, &h, &private, 220);
    assert_eq!(next.artifact.record().entries.len(), 1);
    assert_eq!(
        next.artifact.record().entries[0]
            .snapshot
            .local_claim
            .as_deref(),
        Some(independent[0].as_str())
    );
    complete(&mut store, a, &next, 1, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn a_never_sent_first_pin_request_can_be_replaced_without_changing_identity() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(&mut store, &private, &proof, &[]);
    settle_empty(&mut store, &h, &private);
    let ids = create(&mut store, 1, false, 230);
    let h = drain(&mut store, &private, &proof, &[]);
    let Preparation::Ready(prepared) = store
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
    let identity: Vec<u8> = store
        .db
        .query_row(
            "SELECT identity FROM entity_cursors WHERE kind=4",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let tuple = Key::decode(&identity).unwrap();
    edit(&mut store, tuple.lineage(), 231);
    assert!(matches!(
        store.issue_sync_commit(store.token(), prepared, &private),
        Err(Error::StaleSession)
    ));
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, j) = issue(&mut store, &h, &private, 220);
    let snapshot = &j.artifact.record().entries[0].snapshot;
    assert_eq!(snapshot.key.identity, identity);
    assert_eq!(snapshot.local_claim.as_deref(), Some(ids[0].as_str()));
    let Some(EntityKind::PinTab(p)) = PhiEntity::decode(snapshot.projection.as_ref().unwrap())
        .unwrap()
        .kind
    else {
        panic!()
    };
    assert_eq!(value(&p.title).str(), "Accepted local title 231");
    assert_eq!(snapshot.base_server_version, 0);
    complete(&mut store, a, &j, 1, 1).unwrap();
    assert_eq!(store.db.query_row("SELECT count(*) FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE c.kind=4 AND b.status=?",[journal::Status::WithdrawnUnsent as i64],|r|r.get::<_,i64>(0)).unwrap(),1);
}

#[test]
fn first_pin_pair_publication_keeps_created_lineages_and_recovers_an_unknown_request() {
    for replay in [false, true] {
        first_pair_unknown(replay);
    }
}

fn first_pair_unknown(replay: bool) {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let ids = create_pair(&mut store);
    let mut tuples: Vec<_> = ids
        .iter()
        .map(|id| {
            let lineage: Vec<u8> = store
                .db
                .query_row(
                    "SELECT pin_lineage FROM tab_rows WHERE local_id=?",
                    [id.as_str()],
                    |r| r.get(0),
                )
                .unwrap();
            Key::new(String::from_utf8(lineage).unwrap(), PinOwner::App).unwrap()
        })
        .collect();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM entity_cursors WHERE kind=4",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, j) = issue(&mut store, &h, &private, 210);
    assert_eq!(j.artifact.record().entries.len(), 2);
    let mut sent: Vec<_> = j
        .artifact
        .record()
        .entries
        .iter()
        .map(|e| {
            assert_eq!(e.snapshot.base_server_id, None);
            assert_eq!(e.snapshot.base_server_version, 0);
            Key::decode(&e.snapshot.key.identity).unwrap()
        })
        .collect();
    tuples.sort();
    sent.sort();
    assert_eq!(sent, tuples);
    let exact = a.body().to_vec();
    store.fail_sync_commit(a).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let arrivals: Vec<_> = if replay {
        j.artifact
            .record()
            .entries
            .iter()
            .map(|e| arrival(1, e.snapshot.projection.as_ref().unwrap()))
            .collect()
    } else {
        vec![]
    };
    let h = drain(&mut store, &private, &proof, &arrivals);
    let (a, retry) = issue(&mut store, &h, &private, 220);
    assert_eq!(a.body(), exact);
    assert_eq!(retry.artifact.record(), j.artifact.record());
    complete(&mut store, a, &retry, 1, 1).unwrap();
    for tuple in tuples {
        assert!(store.db.query_row("SELECT server_payload IS NOT NULL AND reconciled_payload=server_payload AND local_claim IS NOT NULL AND pending_outbound IS NULL FROM entity_cursors WHERE kind=4 AND identity=?",[tuple.encode()],|r|r.get::<_,bool>(0)).unwrap());
    }
    drain(&mut store, &private, &proof, &[]);
    for entry in &j.artifact.record().entries {
        assert!(
            !crate::data::sync::arrivals::held_for_key(&store.db, &entry.snapshot.key).unwrap()
        );
    }
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn first_pin_reservations_follow_the_sized_request_not_the_candidate_window() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let ids = create(&mut store, 26, false, 230);
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, j) = issue(&mut store, &h, &private, 210);
    assert_eq!(j.artifact.record().entries.len(), 25);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM entity_cursors WHERE kind=4",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        25
    );
    let first: std::collections::BTreeSet<_> = j
        .artifact
        .record()
        .entries
        .iter()
        .map(|e| e.snapshot.local_claim.clone().unwrap())
        .collect();
    let missing = ids.iter().find(|id| !first.contains(id.as_str())).unwrap();
    assert!(
        !store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM prepared_commits WHERE kind=4 AND local_claim=?)",
                [missing.as_str()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    complete(&mut store, a, &j, 1, 1).unwrap();
    let (a, j) = issue(&mut store, &h, &private, 220);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(
        j.artifact.record().entries[0]
            .snapshot
            .local_claim
            .as_deref(),
        Some(missing.as_str())
    );
    complete(&mut store, a, &j, 1, 1).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM entity_cursors WHERE kind=4 AND server_payload IS NOT NULL",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        26
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn first_pin_claims_hold_canonical_aliases_and_both_sides_of_an_unresolved_pair() {
    for (aliases, reserved) in [(false, false), (false, true), (true, false)] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(&mut store, &private, &proof, &[]);
        settle_empty(&mut store, &h, &private);
        let held = create(&mut store, 2, !aliases, 230);
        if reserved {
            let h = drain(&mut store, &private, &proof, &[]);
            assert!(matches!(
                store
                    .prepare_sync_next(
                        store.token(),
                        &h,
                        OperationId::from_bytes([200; 16]),
                        &private
                    )
                    .unwrap(),
                Preparation::Ready(_)
            ));
        }
        let raw = if aliases {
            // Admitted legacy normalization aliases are not separate targets.
            store
                .commit_lifecycle(|db| {
                    for (id, lineage) in held.iter().zip(["caf\u{00e9}", "cafe\u{0301}"]) {
                        db.execute(
                            "UPDATE tab_rows SET pin_lineage=? WHERE local_id=?",
                            params![lineage.as_bytes(), id.as_str()],
                        )?;
                    }
                    Ok(())
                })
                .unwrap();
            vec![]
        } else {
            let lineage: Vec<u8> = store
                .db
                .query_row(
                    "SELECT pin_lineage FROM tab_rows WHERE local_id=?",
                    [held[0].as_str()],
                    |r| r.get(0),
                )
                .unwrap();
            vec![arrival(
                1,
                &pin(std::str::from_utf8(&lineage).unwrap(), "", "V", 100),
            )]
        };
        let independent = create(&mut store, 1, false, 231);
        let h = drain(&mut store, &private, &proof, &raw);
        if reserved {
            let identity: Vec<u8> = store
                .db
                .query_row(
                    "SELECT identity FROM entity_cursors WHERE kind=4 AND local_claim=?",
                    [held[1].as_str()],
                    |r| r.get(0),
                )
                .unwrap();
            let entity = phi_core::sync::prepared::EntityKey {
                kind: Kind::Pin,
                identity,
            };
            assert!(
                crate::data::pins::publication::snapshot(&store.db, &entity)
                    .unwrap()
                    .is_none()
            );
        }
        let (a, j) = issue(&mut store, &h, &private, 210);
        assert_eq!(j.artifact.record().entries.len(), 1);
        assert_eq!(
            j.artifact.record().entries[0]
                .snapshot
                .local_claim
                .as_deref(),
            Some(independent[0].as_str())
        );
        complete(&mut store, a, &j, 1, 1).unwrap();
        for id in held {
            assert_eq!(store.db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND local_claim=?)",[id.as_str()],|r|r.get::<_,bool>(0)).unwrap(),reserved);
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn transferred_first_claim_rebinds_only_target_identity_and_preserves_source_carriers_and_wait() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    store
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE data_settings SET actual_pin_scope=2,desired_pin_scope=2",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let (profile, _) = metadata_tests::mapped(&store);
    let mut target = PhiEntity::decode(&bookmark_tests::space()).unwrap();
    let Some(EntityKind::Space(s)) = &mut target.kind else {
        panic!()
    };
    s.space_uuid = "claim-target-space".into();
    s.profile_uuid = Some(SettingValue::string(profile, 10));
    s.rank = Some(SettingValue::string("W", 10));
    let mut original = PhiEntity::decode(&pin("transfer-first", "missing-peer", "V", 100)).unwrap();
    let Some(EntityKind::PinTab(p)) = &mut original.kind else {
        panic!()
    };
    p.owner = PinOwner::Space("default-space".into());
    p.title.as_mut().unwrap().unknown = vec![0xa0, 6, 73];
    p.split_partner_uuid.as_mut().unwrap().unknown = vec![0xa0, 6, 74];
    let original = original.encode();
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &target.encode()), arrival(1, &original)],
    );
    let source = Key::new(
        "transfer-first".into(),
        PinOwner::Space("default-space".into()),
    )
    .unwrap();
    let id: String = store
        .db
        .query_row(
            "SELECT local_claim FROM entity_cursors WHERE kind=4 AND identity=?",
            [source.encode()],
            |r| r.get(0),
        )
        .unwrap();
    let (profile, kind, space): (String, i64, Option<String>) = store
        .db
        .query_row(
            "SELECT profile_id,space_ref_kind,space_id FROM tab_rows WHERE local_id=?",
            [&id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    let profile = LocalProfileId::new(profile).unwrap();
    let from = Owner::Space {
        profile: profile.clone(),
        space: if kind == 0 {
            SpaceRef::Default
        } else {
            SpaceRef::Space(LocalSpaceId::new(space.unwrap()).unwrap())
        },
    };
    let target: String=store.db.query_row("SELECT local_ref_id FROM space_mappings WHERE global_uuid=CAST('claim-target-space' AS BLOB)",[],|r|r.get(0)).unwrap();
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([230; 16]),
        expected_revision: None,
        command: Command::TransferPin(phi_core::pins::TransferRequest {
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            transfer: phi_core::pins::Transfer {
                id: LocalTabId::new(id).unwrap(),
                source: from,
                target: Owner::Space {
                    profile,
                    space: SpaceRef::Space(LocalSpaceId::new(target).unwrap()),
                },
                partner_hint: None,
                index: 0,
                index_includes_source: false,
            },
        }),
    };
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &request, date()).unwrap()
    else {
        panic!()
    };
    let seed: crate::values::PinSeedValue = store
        .db
        .query_row(
            "SELECT pin_projection_seed FROM tab_rows WHERE local_id=?",
            [ids[0].as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(seed.0.payload(), original);
    assert!(seed.0.awaiting_partner());
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, deleted) = issue(&mut store, &h, &private, 210);
    // The original source deletion now occupies the native tombstone phase
    // before publication of the preserved target projection.
    assert_eq!(deleted.artifact.record().entries.len(), 1);
    assert!(deleted.artifact.record().entries[0].snapshot.deleted);
    assert_eq!(
        deleted.artifact.record().entries[0].snapshot.key.identity,
        source.encode()
    );
    assert!(store.db.query_row("SELECT server_payload=? AND local_claim IS NULL AND pending_delete=1 FROM entity_cursors WHERE kind=4 AND identity=?",params![original,source.encode()],|r|r.get::<_,bool>(0)).unwrap());
    complete(&mut store, a, &deleted, 2, 1).unwrap();
    let (a, j) = issue(&mut store, &h, &private, 220);
    let snapshot = &j.artifact.record().entries[0].snapshot;
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(snapshot.local_claim.as_deref(), Some(ids[0].as_str()));
    assert_eq!(snapshot.base_server_version, 0);
    assert_eq!(
        Key::decode(&snapshot.key.identity).unwrap(),
        Key::new(
            "transfer-first".into(),
            PinOwner::Space("claim-target-space".into())
        )
        .unwrap()
    );
    let sent = PhiEntity::decode(snapshot.projection.as_ref().unwrap()).unwrap();
    let old = PhiEntity::decode(&original).unwrap();
    assert_eq!(sent.unknown, old.unknown);
    let Some(EntityKind::PinTab(sent)) = sent.kind else {
        panic!()
    };
    let Some(EntityKind::PinTab(old)) = old.kind else {
        panic!()
    };
    assert_eq!(sent.title, old.title);
    assert_eq!(sent.url, old.url);
    assert_eq!(sent.split_partner_uuid, old.split_partner_uuid);
    assert_eq!(sent.unknown, old.unknown);
    complete(&mut store, a, &j, 1, 1).unwrap();
    assert!(store.db.query_row("SELECT server_payload IS NULL AND local_claim IS NULL AND pending_delete=0 AND server_version=2 AND deleted_at_ms IS NOT NULL FROM entity_cursors WHERE kind=4 AND identity=?",[source.encode()],|r|r.get::<_,bool>(0)).unwrap());
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT pending_partner_lineage FROM entity_cursors WHERE kind=4 AND identity=?",
                [&snapshot.key.identity],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        b"missing-peer"
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
