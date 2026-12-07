use super::*;
use phi_core::{pin_identity::Key, wire::PinOwner};
#[path = "data_last_seen_tests.rs"]
mod last_seen;
#[path = "data_pin_local_deletion_tests.rs"]
mod local_deletion;
#[path = "data_pin_split_tests.rs"]
mod split;
#[path = "data_pin_transfer_tests.rs"]
pub(super) mod transfer;
#[path = "data_pin_wait_tests.rs"]
pub(in crate::data::tests) mod waiting;
#[path = "data_pin_wide_command_tests.rs"]
mod wide_commands;

pub(in crate::data::tests) fn established(scope: i64, pair: bool) -> Fixture {
    let fixture = fixture(scope);
    let db = fixture.connection();
    db.execute("UPDATE tab_rows SET pin_lineage=CAST('Legacy-ǅ' AS BLOB),content_intent=NULL,content_stamp=900 WHERE local_id='pin-a'",[]).unwrap();
    let wire_owner = match scope {
        0 => PinOwner::App,
        1 => {
            db.execute(
                "INSERT INTO profile_mappings VALUES('Default',CAST('owner-name' AS BLOB),0,0)",
                [],
            )
            .unwrap();
            PinOwner::Profile("owner-name".into())
        }
        _ => {
            db.execute(
                "INSERT INTO space_mappings VALUES(?,?,CAST('owner-name' AS BLOB),0,0)",
                params![
                    if scope == 2 { 1 } else { 0 },
                    if scope == 2 { "work" } else { "" }
                ],
            )
            .unwrap();
            PinOwner::Space("owner-name".into())
        }
    };
    if pair {
        db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,space_id,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,content_stamp,revision,split_partner) SELECT 'pin-b',3,1,'é','https://pin.test/',1,created_at,updated_at,0,'',0,0,0,profile_id,space_ref_kind,space_id,CAST('Other-ǅ' AS BLOB),0,pin_owner_kind,pin_owner_id,900,0,'pin-a' FROM tab_rows WHERE local_id='pin-a'",[]).unwrap();
        db.execute(
            "UPDATE tab_rows SET split_partner='pin-b' WHERE local_id='pin-a'",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tab_assets VALUES('pin-b',1,0,x'ff0001',NULL,NULL)",
            [],
        )
        .unwrap();
    }
    for (id, lineage, partner) in if pair {
        vec![
            ("pin-a", "legacy-ǅ", "other-ǅ"),
            ("pin-b", "other-ǅ", "legacy-ǅ"),
        ]
    } else {
        vec![("pin-a", "legacy-ǅ", "")]
    } {
        let key = Key::new(lineage.into(), wire_owner.clone()).unwrap();
        let mut title = wire::SettingValue::string("é", 900);
        title.unknown = vec![0x78, 20];
        let bytes = wire::PhiEntity {
            kind: Some(wire::EntityKind::PinTab(wire::PinTabEntity {
                pin_uuid: lineage.into(),
                owner: wire_owner.clone(),
                title: Some(title),
                url: Some(wire::SettingValue::string("https://pin.test/", 850)),
                split_partner_uuid: Some(wire::SettingValue::string(partner, 800)),
                rank: Some(wire::SettingValue::string("aV", 700)),
                unknown: vec![0x78, 21],
                ..Default::default()
            })),
            unknown: vec![0x78, 22],
        }
        .encode();
        db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,reconciled_payload,comparison_version,local_claim,owner_uuid,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(4,?,?,7,?,?,1,?,?,0,0,0,0,0,0,0,0,0)",params![key.encode(),format!("server-{id}"),bytes,bytes,id,key.owner_key().as_bytes()]).unwrap();
    }
    fixture
}
fn saved_cursors(db: &Connection) -> Vec<Vec<rusqlite::types::Value>> {
    db.prepare("SELECT * FROM entity_cursors WHERE kind=4 ORDER BY identity")
        .unwrap()
        .query_map([], |r| {
            (0..r.as_ref().column_count()).map(|i| r.get(i)).collect()
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn deletion(scope: i64, operation: u8) -> Request {
    let mut command = edit(scope, operation, None, None);
    command.command = Command::DeletePin(phi_core::pins::Delete {
        only_this_pane: false,
        id: LocalTabId::new("pin-a".into()).unwrap(),
        owner: owner(scope),
        scope_generation: Generation::new(4).unwrap(),
    });
    command
}

#[test]
fn established_pin_claims_keep_exact_identity_baselines_and_field_unknowns_across_edit_retry() {
    for scope in 0..4 {
        for pair in [false, true] {
            let fixture = established(scope, pair);
            let saved = saved_cursors(&fixture.connection());
            let original = metadata(&fixture.connection());
            let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
            let mut store = Store::open(&mut control, &fixture.path).unwrap();
            assert_eq!(store.control.state().unwrap().high_water, 900);
            let command = edit(scope, 170, Some("changed"), None);
            store.failure = Some(Failure::Commit);
            assert_eq!(
                store.execute_at(store.token(), &command, date()),
                Err(Error::CommitOutcomeUnknown)
            );
            drop(store);
            drop(control);
            let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
            let mut store = Store::open(&mut control, &fixture.path).unwrap();
            assert_eq!(
                store.execute_at(store.token(), &command, date()).unwrap(),
                Outcome::Changed(StoreRevision::new(1).unwrap())
            );
            assert_eq!(saved_cursors(&store.db), saved);
            assert_eq!(metadata(&store.db), original);
            let intent = intents(&store.db);
            assert_eq!(intent.get(Field::Title).unwrap().updated_at_ms, 1123);
            assert_eq!(intent.get(Field::Title).unwrap().unknown, vec![0x78, 20]);
            assert!(intent.get(Field::Url).is_none());
            assert!(intent.get(Field::SplitPartner).is_none());
        }
    }
}

#[test]
fn pin_deletion_keeps_published_or_unsent_history_and_returns_the_original_receipt() {
    for scope in 0..4 {
        for state in 0..4 {
            if scope == 0 && state == 3 {
                continue;
            }
            let fixture = established(scope, true);
            let db = fixture.connection();
            match state {
                1 => {
                    db.execute("UPDATE entity_cursors SET pending_outbound=server_payload,server_id=NULL,server_version=0,server_payload=NULL,reconciled_payload=NULL WHERE kind=4",[]).unwrap();
                }
                2 | 3 => {
                    db.execute("DELETE FROM entity_cursors WHERE kind=4", [])
                        .unwrap();
                }
                _ => {}
            }
            if state == 3 {
                db.execute("DELETE FROM profile_mappings", []).unwrap();
                db.execute("DELETE FROM space_mappings", []).unwrap();
            }
            let saved = saved_cursors(&db);
            let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
            let mut store = Store::open(&mut control, &fixture.path).unwrap();
            let command = deletion(scope, 171);
            store.failure = Some(Failure::Commit);
            assert_eq!(
                store.execute_at(store.token(), &command, date()),
                Err(Error::CommitOutcomeUnknown)
            );
            drop(store);
            drop(control);
            let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
            let mut store = Store::open(&mut control, &fixture.path).unwrap();
            let outcome = store.execute_at(store.token(), &command, date()).unwrap();
            assert_eq!(outcome, Outcome::Changed(StoreRevision::new(1).unwrap()));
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
                        "SELECT count(*) FROM tab_assets WHERE tab_id IN ('pin-a','pin-b')",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                0
            );
            let cursors = saved_cursors(&store.db);
            assert_eq!(cursors.len(), if state == 3 { 0 } else { 2 });
            for (i, cursor) in cursors.iter().enumerate() {
                use rusqlite::types::Value as V;
                assert_eq!(cursor[9], V::Null); // local_claim
                assert_eq!(cursor[11], V::Null); // pending_outbound
                assert_eq!(cursor[16], V::Integer(i64::from(state == 0)));
                assert_eq!(cursor[17], V::Integer(1123));
                assert_eq!(cursor[31], V::Integer(i64::from(state != 0)));
                assert_eq!(
                    cursor[20],
                    if state == 0 {
                        V::Null
                    } else {
                        V::Integer(1123)
                    }
                );
                if state < 2 {
                    for column in [1, 2, 3, 4, 5, 12] {
                        assert_eq!(cursor[column], saved[i][column]);
                    }
                }
            }
            let digest = fixture.scan().digest();
            assert_eq!(
                store.execute_at(store.token(), &command, date()).unwrap(),
                outcome
            );
            assert_eq!(fixture.scan().digest(), digest);
        }
    }
}

#[test]
fn pin_delete_faults_restore_rows_links_assets_cursors_and_receipts() {
    for failure in [
        Failure::Reservation,
        Failure::PinIntent(0),
        Failure::Asset(0),
        Failure::DeleteRow(0),
        Failure::PinIntent(1),
        Failure::Asset(1),
        Failure::DeleteRow(1),
        Failure::Sequence,
        Failure::Receipt,
    ] {
        let fixture = established(1, true);
        let before = fixture.scan().digest();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let command = deletion(1, 172);
        store.failure = Some(failure);
        assert_eq!(
            store.execute_at(store.token(), &command, date()),
            Err(Error::Storage(None)),
            "{failure:?}"
        );
        assert_eq!(fixture.scan().digest(), before);
        assert!(
            store
                .receipt(store.token(), command.operation)
                .unwrap()
                .is_none()
        );
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &command, date()).unwrap(),
            Outcome::Changed(StoreRevision::new(1).unwrap())
        );
        assert_eq!(store.control.state().unwrap().high_water, 1124);
    }
}

#[test]
fn deletion_refusals_and_actual_sqlite_write_refusal_leave_pin_evidence_intact() {
    let fixture = established(1, true);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    for (index, reason) in [
        Rejection::StaleScope,
        Rejection::WrongOwner,
        Rejection::NotFound,
    ]
    .into_iter()
    .enumerate()
    {
        let mut command = deletion(1, 180 + index as u8);
        let Command::DeletePin(pin) = &mut command.command else {
            panic!()
        };
        match index {
            0 => pin.scope_generation = Generation::new(3).unwrap(),
            1 => pin.owner = Owner::App,
            _ => pin.id = LocalTabId::new("absent".into()).unwrap(),
        }
        assert_eq!(
            store.execute_at(store.token(), &command, date()).unwrap(),
            Outcome::Rejected {
                revision: StoreRevision::new(0).unwrap(),
                reason
            }
        );
        assert_eq!(store.control.state().unwrap().high_water, 900);
    }
    let before = fixture.scan().digest();
    let command = deletion(1, 183);
    store.db.pragma_update(None, "query_only", true).unwrap();
    assert!(matches!(
        store.execute_at(store.token(), &command, date()),
        Err(Error::Storage(Some(8)))
    ));
    assert_eq!(fixture.scan().digest(), before);
    assert!(
        store
            .receipt(store.token(), command.operation)
            .unwrap()
            .is_none()
    );
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let outcome = store.execute_at(store.token(), &command, date()).unwrap();
    assert_eq!(outcome, Outcome::Changed(StoreRevision::new(1).unwrap()));
    let mut changed = command.clone();
    let Command::DeletePin(pin) = &mut changed.command else {
        panic!()
    };
    pin.id = LocalTabId::new("pin-b".into()).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &changed, date()),
        Err(Error::OperationIdConflict)
    );
}

#[test]
fn deletion_history_reserves_creation_identity_and_neighbor_rollback_is_atomic() {
    for published in [false, true] {
        let fixture = established(1, false);
        let db = fixture.connection();
        let create = create(1, 190, false);
        let lineage = phi_core::ids::generate_pin_lineage(create.store, create.operation, 0);
        let key = Key::new(
            lineage.as_str().into(),
            PinOwner::Profile("owner-name".into()),
        )
        .unwrap();
        let bytes: Vec<u8> = db
            .query_row(
                "SELECT server_payload FROM entity_cursors WHERE kind=4",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let mut entity = wire::PhiEntity::decode(&bytes).unwrap();
        let Some(wire::EntityKind::PinTab(pin)) = &mut entity.kind else {
            panic!()
        };
        pin.pin_uuid = lineage.as_str().into();
        db.execute("UPDATE entity_cursors SET identity=?,server_payload=?,reconciled_payload=? WHERE kind=4",params![key.encode(),entity.encode(),entity.encode()]).unwrap();
        db.execute(
            "UPDATE tab_rows SET pin_lineage=? WHERE local_id='pin-a'",
            [lineage.as_bytes()],
        )
        .unwrap();
        if !published {
            db.execute("DELETE FROM entity_cursors WHERE kind=4", [])
                .unwrap();
        }
        // A surviving unranked neighbor must be reindexed and derived at zero,
        // while all its local metadata and original edit dates remain intact.
        db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,revision,content_edited_at,location_edited_at) SELECT 'neighbor',3,1,'other','https://other.test/',1,created_at,updated_at,0,'',0,0,0,profile_id,CAST('neighbor' AS BLOB),0,pin_owner_kind,pin_owner_id,0,content_edited_at,location_edited_at FROM tab_rows WHERE local_id='pin-a'",[]).unwrap();
        let dates:Vec<rusqlite::types::Value>=db.query_row("SELECT created_at,updated_at,content_edited_at,location_edited_at FROM tab_rows WHERE local_id='neighbor'",[],|r|(0..4).map(|i|r.get(i)).collect()).unwrap();
        let before = fixture.scan().digest();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let delete = deletion(1, 191);
        store.failure = Some(Failure::MoveRow(0));
        assert_eq!(
            store.execute_at(store.token(), &delete, date()),
            Err(Error::Storage(None))
        );
        assert_eq!(fixture.scan().digest(), before);
        store.failure = None;
        store.execute_at(store.token(), &delete, date()).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &create, date()).unwrap(),
            Outcome::Rejected {
                revision: StoreRevision::new(1).unwrap(),
                reason: Rejection::InvalidState
            }
        );
        let after:Vec<rusqlite::types::Value>=store.db.query_row("SELECT created_at,updated_at,content_edited_at,location_edited_at FROM tab_rows WHERE local_id='neighbor'",[],|r|(0..4).map(|i|r.get(i)).collect()).unwrap();
        assert_eq!(after, dates);
        let (index, rank): (i64, crate::values::RankValue) = store
            .db
            .query_row(
                "SELECT local_index,rank FROM tab_rows WHERE local_id='neighbor'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((index, rank.0.stamp()), (0, 0));
    }
}

#[test]
fn inconsistent_claims_aliases_and_history_collisions_refuse_mount_without_mutation() {
    for fault in 0..12 {
        let fixture = established(1, false);
        let db = fixture.connection();
        match fault {
            0 => {
                db.execute("UPDATE entity_cursors SET local_claim='a' WHERE kind=4", [])
                    .unwrap();
            }
            1 => {
                db.execute(
                    "UPDATE entity_cursors SET owner_uuid=CAST('wrong' AS BLOB) WHERE kind=4",
                    [],
                )
                .unwrap();
            }
            2 => {
                db.execute("UPDATE entity_cursors SET server_id='' WHERE kind=4", [])
                    .unwrap();
            }
            3 => {
                db.execute(
                    "UPDATE profile_mappings SET global_uuid=CAST('different' AS BLOB)",
                    [],
                )
                .unwrap();
            }
            4 => {
                db.execute("UPDATE entity_cursors SET pending_owner_uuid=CAST('pending' AS BLOB) WHERE kind=4",[]).unwrap();
            }
            5 => {
                db.execute("UPDATE tab_rows SET pin_lineage=CAST('different' AS BLOB) WHERE local_id='pin-a'",[]).unwrap();
            }
            6..=8 => {
                let bytes: Vec<u8> = db
                    .query_row(
                        "SELECT server_payload FROM entity_cursors WHERE kind=4",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                let mut entity = wire::PhiEntity::decode(&bytes).unwrap();
                let Some(wire::EntityKind::PinTab(pin)) = &mut entity.kind else {
                    panic!()
                };
                match fault {
                    6 => pin.owner = PinOwner::Space("owner-name".into()),
                    7 => {
                        pin.title = Some(wire::SettingValue {
                            value: Some(wire::Scalar::Bool(false)),
                            ..Default::default()
                        })
                    }
                    _ => pin.pin_uuid = "legacy-ǆ".into(),
                }
                db.execute(
                    "UPDATE entity_cursors SET server_payload=? WHERE kind=4",
                    [entity.encode()],
                )
                .unwrap();
            }
            9 | 10 => {
                let key = Key::new(
                    if fault == 9 { "legacy-ǅ" } else { "different" }.into(),
                    if fault == 9 {
                        PinOwner::Space("owner-name".into())
                    } else {
                        PinOwner::Profile("owner-name".into())
                    },
                )
                .unwrap();
                db.execute("INSERT INTO entity_cursors(kind,identity,server_version,comparison_version,local_claim,owner_uuid,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(4,?,0,1,?,CAST('owner-name' AS BLOB),0,0,0,0,0,0,0,0,0)",params![key.encode(),if fault==10 {Some("pin-a")} else {None}]).unwrap();
            }
            _ => {
                db.execute(
                    "UPDATE entity_cursors SET local_claim=NULL WHERE kind=4",
                    [],
                )
                .unwrap();
                db.execute("UPDATE tab_rows SET pin_lineage=CAST('legacy-ǅ' AS BLOB) WHERE local_id='pin-a'",[]).unwrap();
                let key =
                    Key::new("legacy-ǆ".into(), PinOwner::Profile("owner-name".into())).unwrap();
                db.execute("UPDATE entity_cursors SET identity=?,server_payload=NULL,reconciled_payload=NULL WHERE kind=4",[key.encode()]).unwrap();
            }
        }
        let before = fixture.scan().digest();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let state = control.state().unwrap();
        let checkpoint = control.checkpoint().unwrap();
        assert!(
            Store::open(&mut control, &fixture.path).is_err(),
            "fault {fault}"
        );
        assert_eq!(control.state().unwrap(), state);
        assert_eq!(control.checkpoint().unwrap(), checkpoint);
        assert_eq!(fixture.scan().digest(), before);
    }
}
