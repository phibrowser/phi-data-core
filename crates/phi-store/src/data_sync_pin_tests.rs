//! Actual account-page transactions, using only synthetic transport and stores.
use super::*;
use phi_core::{
    pin_identity::Key,
    wire::{EntityKind, PhiEntity, PinOwner, PinTabEntity, SettingValue, value},
};
#[path = "data_sync_pin_dormant_tests.rs"]
mod dormant_tests;
#[path = "data_sync_pin_orphan_tests.rs"]
mod orphan_tests;
#[path = "data_sync_pin_publish_tests.rs"]
pub(in crate::data::tests) mod publication_tests;

fn pin(id: &str, partner: &str, rank: &str, stamp: i64) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::PinTab(PinTabEntity {
            pin_uuid: id.into(),
            owner: PinOwner::App,
            title: Some(SettingValue::string(id, stamp)),
            url: Some(SettingValue::string("https://pin.test/remote", stamp)),
            split_partner_uuid: Some(SettingValue::string(partner, stamp)),
            rank: Some(SettingValue::string(rank, stamp)),
            created_at_ms: 12,
            source: 3,
            split_pane_uuids: None,
            split_layout: None,
            unknown: vec![0xa0, 6, 71],
        })),
        unknown: vec![0xa0, 6, 72],
    }
    .encode()
}
fn app_scope(store: &mut Store<'_, '_>) {
    store
        .commit_lifecycle(|db| {
            fixture_pin_scope(db, 0)?;
            Ok(())
        })
        .unwrap();
}
fn request_scope(
    store: &mut Store<'_, '_>,
    target: phi_core::pins::Scope,
) -> crate::data::pin_scope::Pending {
    let before = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let request = Request {
        operation: OperationId::from_bytes([246; 16]),
        store: store.token.store,
        expected_revision: None,
        command: Command::ChangePinScope(phi_core::pins::scope::ChangeScope {
            source: before.actual,
            target,
            generation: before.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::PinScopeRequested { .. }
    ));
    store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .pending
        .unwrap()
}
fn cancel_scope(store: &mut Store<'_, '_>, pending: &crate::data::pin_scope::Pending) {
    let request = Request {
        operation: OperationId::from_bytes([247; 16]),
        store: store.token.store,
        expected_revision: None,
        command: Command::CancelPinScope(phi_core::pins::scope::CancelScope {
            transition: pending.operation,
            desired_revision: pending.revision,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(_)
    ));
}
fn key(id: &str) -> Vec<u8> {
    Key::new(id.into(), PinOwner::App).unwrap().encode()
}
fn local(db: &Connection, id: &str) -> String {
    db.query_row(
        "SELECT local_claim FROM entity_cursors WHERE kind=4 AND identity=?",
        [key(id)],
        |r| r.get(0),
    )
    .unwrap_or_else(|error| panic!("missing Pin cursor for {id}: {error}"))
}
fn arrival(version: u64, raw: &[u8]) -> Vec<u8> {
    metadata_tests::arrival(version, raw)
}
fn land(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    marker: &[u8],
    entries: &[Vec<u8>],
) {
    let h = begin(store, private, proof);
    finish(store, &h, private, &page(marker, false, entries)).unwrap();
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
}

#[test]
fn pin_projection_storage_failure_is_not_a_successful_parked_page() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    land(
        &mut store,
        &private,
        &proof,
        b"readable",
        &[arrival(1, &pin("read-failure", "", "V", 100))],
    );
    let before = f.scan();
    let raw = pin("read-failure", "", "W", 200);
    let incoming = crate::data::pins::PageIncoming {
        transport: wire::updates::decode_entity(&arrival(2, &raw)).unwrap(),
        plaintext: raw,
    };
    let tx = store.db.unchecked_transaction().unwrap();
    // Force the projection's scalar read to fail without changing the claim
    // scan. This is synthetic transactional fault injection, not mount input.
    tx.execute(
        "ALTER TABLE tab_rows RENAME COLUMN source TO unavailable_source",
        [],
    )
    .unwrap();
    assert!(matches!(
        crate::data::pins::land_page(&tx, &[incoming], &[], &[], 1000, |_| Ok(())),
        Err(Error::Storage(_))
    ));
    tx.rollback().unwrap();
    assert_eq!(f.scan().digest(), before.digest());
}

#[test]
fn admitted_titlecase_pin_tuples_keep_exact_identity_across_pairing_and_updates() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let a = pin("legacy-ǅ", "peer-ǅ", "V", 100);
    land(
        &mut store,
        &private,
        &proof,
        b"titlecase-a",
        &[arrival(1, &a)],
    );
    let first = local(&store.db, "legacy-ǅ");
    let b = pin("peer-ǅ", "legacy-ǅ", "W", 101);
    land(
        &mut store,
        &private,
        &proof,
        b"titlecase-b",
        &[arrival(1, &b)],
    );
    let second = local(&store.db, "peer-ǅ");
    let mut newer = PhiEntity::decode(&a).unwrap();
    let Some(EntityKind::PinTab(p)) = &mut newer.kind else {
        panic!()
    };
    p.title = Some(SettingValue::string("Updated titlecase Pin", 200));
    let newer = newer.encode();
    land(
        &mut store,
        &private,
        &proof,
        b"titlecase-new",
        &[arrival(2, &newer)],
    );
    assert_eq!(local(&store.db, "legacy-ǅ"), first);
    assert_eq!(local(&store.db, "peer-ǅ"), second);
    for (identity, id, peer, raw) in [
        ("legacy-ǅ", &first, &second, &newer),
        ("peer-ǅ", &second, &first, &b),
    ] {
        let saved: (Vec<u8>, Vec<u8>, Option<Vec<u8>>) = store.db.query_row("SELECT server_payload,reconciled_payload,pending_partner_lineage FROM entity_cursors WHERE kind=4 AND identity=?", [key(identity)], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
        assert_eq!(saved, (raw.clone(), raw.clone(), None));
        let partner: String = store
            .db
            .query_row(
                "SELECT split_partner FROM tab_rows WHERE local_id=?",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(&partner, peer);
    }
    // Lookup normalization cannot mint a second wire claim or adopt the first.
    land(
        &mut store,
        &private,
        &proof,
        b"titlecase-alias",
        &[
            arrival(1, &pin("legacy-ǆ", "", "X", 300)),
            arrival(1, &pin("independent", "", "Y", 300)),
        ],
    );
    assert!(
        !store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=?)",
                [key("legacy-ǆ")],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    assert_eq!(local(&store.db, "legacy-ǅ"), first);
    local(&store.db, "independent");
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn a_prior_builds_held_pin_lands_after_restart_without_server_replay() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let raw = pin("old-build", "", "V", 100);
    // Default fixture scope is Profile; an App arrival is durably held.
    land(
        &mut store,
        &private,
        &proof,
        b"prior-marker",
        &[arrival(1, &raw)],
    );
    store.commit_lifecycle(|db| {
        db.execute("UPDATE unreadable_arrivals SET build_discriminator='phi-sync-landing-v9' WHERE inferred_kind=4", [])?;
        Ok(())
    }).unwrap();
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
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    app_scope(&mut store);
    land(&mut store, &private, &proof, b"empty-next-page", &[]);
    local(&store.db, "old-build");
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT server_payload FROM entity_cursors WHERE kind=4 AND identity=?",
                [key("old-build")],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        raw
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn newer_unsupported_pin_evidence_blocks_older_live_input_until_a_supported_successor() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    land(
        &mut store,
        &private,
        &proof,
        b"blocked-version",
        &[
            arrival(2, &pin("versioned", "", "!invalid-rank!", 200)),
            arrival(1, &pin("versioned", "", "V", 100)),
            arrival(1, &pin("independent", "", "W", 100)),
        ],
    );
    local(&store.db, "independent");
    assert!(
        !store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=?)",
                [key("versioned")],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let raw = pin("versioned", "", "X", 300);
    land(
        &mut store,
        &private,
        &proof,
        b"supported-successor",
        &[arrival(3, &raw)],
    );
    local(&store.db, "versioned");
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT server_payload FROM entity_cursors WHERE kind=4 AND identity=?",
                [key("versioned")],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        raw
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pin_page_creates_reciprocal_rows_and_exact_cursors_with_one_marker_commit() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let a = pin("page-a", "page-b", "W", 100);
    let b = pin("page-b", "page-a", "V", 101);
    let h = begin(&mut store, &private, &proof);
    let before = header(&store.db).unwrap();
    assert_eq!(
        finish(
            &mut store,
            &h,
            &private,
            &page(b"pins-pair", false, &[arrival(1, &a), arrival(1, &b)]),
        )
        .unwrap(),
        sync::Progress::Drained { held_arrivals: 0 }
    );
    assert_eq!(header(&store.db).unwrap(), (before.0 + 1, before.1 + 1));
    let ids = (local(&store.db, "page-a"), local(&store.db, "page-b"));
    for (identity, raw, id, peer, index) in [
        ("page-a", &a, &ids.0, &ids.1, 1),
        ("page-b", &b, &ids.1, &ids.0, 0),
    ] {
        let saved:(Vec<u8>,Vec<u8>,Option<Vec<u8>>)=store.db.query_row("SELECT server_payload,reconciled_payload,pending_partner_lineage FROM entity_cursors WHERE kind=4 AND identity=?",[key(identity)],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!(saved, (raw.clone(), raw.clone(), None));
        let row:(String,i64,i64,Option<Vec<u8>>)=store.db.query_row("SELECT split_partner,local_index,content_stamp,content_intent FROM tab_rows WHERE local_id=?",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
        let Some(EntityKind::PinTab(payload)) = PhiEntity::decode(raw).unwrap().kind else {
            panic!()
        };
        assert_eq!(
            row,
            (
                peer.clone(),
                index,
                value(&payload.title).updated_at_ms,
                None
            )
        );
    }
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(local(&store.db, "page-a"), ids.0);
    assert_eq!(
        store.sync_state(store.token()).unwrap().unwrap().marker,
        Some(b"pins-pair".to_vec())
    );
}

#[test]
fn separate_pin_pages_complete_a_durable_wait_without_fabricating_split_edits() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let a = pin("page-a", "PAGE-B", "V", 100);
    land(&mut store, &private, &proof, b"waiting", &[arrival(1, &a)]);
    let a_id = local(&store.db, "page-a");
    assert!(
        store
            .db
            .query_row(
                "SELECT split_partner IS NULL FROM tab_rows WHERE local_id=?",
                [&a_id],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT pending_partner_lineage FROM entity_cursors WHERE kind=4 AND identity=?",
                [key("page-a")],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        b"page-b"
    );
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let b = pin("page-b", "page-a", "W", 101);
    land(&mut store, &private, &proof, b"resolved", &[arrival(1, &b)]);
    let b_id = local(&store.db, "page-b");
    assert!(store.db.query_row("SELECT a.split_partner=?2 AND b.split_partner=?1 AND a.content_intent IS NULL AND b.content_intent IS NULL FROM tab_rows a,tab_rows b WHERE a.local_id=?1 AND b.local_id=?2",params![a_id,b_id],|r|r.get::<_,bool>(0)).unwrap());
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT reconciled_payload FROM entity_cursors WHERE kind=4 AND identity=?",
                [key("page-a")],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        a
    );
    assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND pending_partner_lineage IS NOT NULL)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn every_pin_page_write_boundary_recovers_previous_state_or_the_complete_pair() {
    let mut visited = 0;
    for failure in [
        Failure::SyncPage(0),
        Failure::SyncPage(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ]
    .into_iter()
    .chain((0..40).map(Failure::SyncPin))
    {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        store.failure = Some(failure);
        let result = finish(
            &mut store,
            &h,
            &private,
            &page(
                b"pin-atomic",
                false,
                &[
                    arrival(1, &pin("page-a", "page-b", "V", 100)),
                    arrival(1, &pin("page-b", "page-a", "W", 101)),
                ],
            ),
        );
        let exhausted = matches!(failure, Failure::SyncPin(_)) && result.is_ok();
        if !exhausted {
            assert_eq!(
                result,
                Err(if failure == Failure::Commit {
                    Error::CommitOutcomeUnknown
                } else {
                    Error::Storage(None)
                }),
                "{failure:?}"
            );
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        if failure == Failure::Commit || exhausted {
            let a = local(&store.db, "page-a");
            let b = local(&store.db, "page-b");
            assert!(store.db.query_row("SELECT a.split_partner=?2 AND b.split_partner=?1 FROM tab_rows a,tab_rows b WHERE a.local_id=?1 AND b.local_id=?2",params![a,b],|r|r.get::<_,bool>(0)).unwrap());
            assert_eq!(
                store.sync_state(store.token()).unwrap().unwrap().marker,
                Some(b"pin-atomic".to_vec())
            );
        } else {
            assert_eq!(f.scan().digest(), before.digest(), "{failure:?}");
        }
        visited += 1;
        if exhausted {
            break;
        }
    }
    assert!(visited > 10 && visited < 45);
}

#[test]
fn a_held_account_scope_envelope_prevents_landing_under_local_actual_scope() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let setting = PhiEntity {
        kind: Some(EntityKind::Setting(wire::SettingEntity {
            values: std::collections::BTreeMap::from([(
                "PhiPinnedTabScope".into(),
                SettingValue::string("profile", 300),
            )]),
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode();
    land(
        &mut store,
        &private,
        &proof,
        b"scope-held",
        &[
            arrival(1, &pin("page-a", "", "V", 100)),
            arrival(1, &setting),
        ],
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=0",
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
fn a_newer_content_page_merges_accepted_local_intent_and_keeps_latest_unknowns() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    land(
        &mut store,
        &private,
        &proof,
        b"pin-base",
        &[arrival(1, &pin("page-a", "", "V", 100))],
    );
    let id = local(&store.db, "page-a");
    let request = Request {
        operation: OperationId::from_bytes([241; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command: Command::EditPin(phi_core::pins::Edit {
            id: LocalTabId::new(id.clone()).unwrap(),
            owner: phi_core::pins::Owner::App,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            title: Some("local accepted title".into()),
            url: None,
        }),
    };
    store.execute_at(store.token(), &request, date()).unwrap();
    let raw = pin("page-a", "", "W", 101);
    let mut incoming = PhiEntity::decode(&raw).unwrap();
    let Some(EntityKind::PinTab(p)) = &mut incoming.kind else {
        panic!()
    };
    p.title.as_mut().unwrap().unknown = vec![0xa0, 6, 99];
    p.url = Some(SettingValue::string("https://pin.test/later", 200));
    incoming.unknown = vec![0xa0, 6, 98];
    let raw = incoming.encode();
    land(
        &mut store,
        &private,
        &proof,
        b"pin-merge",
        &[arrival(2, &raw)],
    );
    let (server,merged,outbound):(Vec<u8>,Vec<u8>,Vec<u8>)=store.db.query_row("SELECT server_payload,reconciled_payload,pending_outbound FROM entity_cursors WHERE kind=4 AND identity=?",[key("page-a")],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    assert_eq!(server, raw);
    assert_eq!(merged, outbound);
    let merged = PhiEntity::decode(&merged).unwrap();
    assert_eq!(merged.unknown, vec![0xa0, 6, 98]);
    let Some(EntityKind::PinTab(p)) = merged.kind else {
        panic!()
    };
    assert_eq!(value(&p.title).str(), "local accepted title");
    assert_eq!(value(&p.title).unknown, vec![0xa0, 6, 99]);
    assert_eq!(value(&p.url).str(), "https://pin.test/later");
    assert_eq!(value(&p.url).updated_at_ms, 200);
    assert!(
        store
            .db
            .query_row(
                "SELECT content_intent IS NULL AND needs_metadata=1 FROM tab_rows WHERE local_id=?",
                [&id],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(local(&store.db, "page-a"), id);
}

#[test]
fn pin_page_resolves_profile_and_same_page_default_space_mappings() {
    for scope in [1, 2] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        store
            .commit_lifecycle(|db| {
                db.execute(
                    "INSERT INTO data_settings VALUES(1,?1,?1,0,0,NULL,NULL)",
                    [scope],
                )?;
                Ok(())
            })
            .unwrap();
        let owner = if scope == 1 {
            PinOwner::Profile(metadata_tests::mapped(&store).0)
        } else {
            PinOwner::Space("default-space".into())
        };
        let mut raw = PhiEntity::decode(&pin("mapped-pin", "", "V", 100)).unwrap();
        let Some(EntityKind::PinTab(p)) = &mut raw.kind else {
            panic!()
        };
        p.owner = owner.clone();
        let raw = raw.encode();
        let mut entries = vec![arrival(1, &raw)];
        if scope == 2 {
            entries.push(arrival(1, &bookmark_tests::space()));
        }
        land(&mut store, &private, &proof, b"mapped-pin", &entries);
        let local: String = store
            .db
            .query_row(
                "SELECT local_claim FROM entity_cursors WHERE kind=4 AND identity=?",
                [Key::new("mapped-pin".into(), owner).unwrap().encode()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT pin_owner_kind FROM tab_rows WHERE local_id=?",
                    [local],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            scope
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn a_late_counterpart_cannot_overwrite_an_explicit_cancellation_of_the_wait() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    land(
        &mut store,
        &private,
        &proof,
        b"pin-wait",
        &[arrival(1, &pin("page-a", "page-b", "V", 100))],
    );
    let id = local(&store.db, "page-a");
    let request = Request {
        operation: OperationId::from_bytes([242; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command: Command::SetPinSplit(phi_core::pins::SetPinSplit {
            panes: Vec::new(),
            id: LocalTabId::new(id.clone()).unwrap(),
            owner: phi_core::pins::Owner::App,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            partner: None,
            layout: phi_core::bookmarks::editing::Patch::Keep,
        }),
    };
    store.execute_at(store.token(), &request, date()).unwrap();
    let original: Vec<u8> = store
        .db
        .query_row(
            "SELECT content_intent FROM tab_rows WHERE local_id=?",
            [&id],
            |r| r.get(0),
        )
        .unwrap();
    land(
        &mut store,
        &private,
        &proof,
        b"late-counterpart",
        &[arrival(1, &pin("page-b", "page-a", "W", 101))],
    );
    assert!(store.db.query_row("SELECT split_partner IS NULL AND content_intent=?2 FROM tab_rows WHERE local_id=?1",params![id,original],|r|r.get::<_,bool>(0)).unwrap());
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=0",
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
fn a_timestamp_only_pin_page_keeps_the_existing_wait_and_exact_new_baseline() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    land(
        &mut store,
        &private,
        &proof,
        b"first-wait",
        &[arrival(1, &pin("page-a", "page-b", "V", 100))],
    );
    let id = local(&store.db, "page-a");
    let next = pin("page-a", "page-b", "V", 200);
    land(
        &mut store,
        &private,
        &proof,
        b"restamped-wait",
        &[arrival(2, &next)],
    );
    let saved:(Vec<u8>,Vec<u8>,Vec<u8>)=store.db.query_row("SELECT server_payload,reconciled_payload,pending_partner_lineage FROM entity_cursors WHERE kind=4 AND identity=?",[key("page-a")],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    assert_eq!(saved, (next.clone(), next, b"page-b".to_vec()));
    assert!(store.db.query_row("SELECT split_partner IS NULL AND content_intent IS NULL FROM tab_rows WHERE local_id=?",[&id],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(local(&store.db, "page-a"), id);
}
