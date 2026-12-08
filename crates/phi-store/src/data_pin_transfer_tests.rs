use super::*;
use crate::values::{PinSeedValue, RankValue};
use rusqlite::types::Value;
use std::collections::BTreeMap;

pub(super) fn target(scope: i64) -> Owner {
    if scope == 1 {
        Owner::Profile(LocalProfileId::new("Target".into()).unwrap())
    } else {
        Owner::Space {
            profile: LocalProfileId::new("Target".into()).unwrap(),
            space: SpaceRef::Space(LocalSpaceId::new("dest".into()).unwrap()),
        }
    }
}
pub(in crate::data) fn fixture_target(scope: i64, pair: bool, mapped: bool) -> Fixture {
    let fixture = established(scope, pair);
    let db = fixture.connection();
    db.execute(
        "INSERT INTO profiles VALUES('Target','target-guid',NULL,NULL,NULL,0,0,0)",
        [],
    )
    .unwrap();
    db.execute("INSERT INTO spaces SELECT 'dest','Target','Destination','#aaa','space',0,0,created_at,updated_at,0,0 FROM spaces WHERE local_id='work'",[]).unwrap();
    if mapped {
        db.execute(
            if scope == 1 {
                "INSERT INTO profile_mappings VALUES('Target',CAST('target-name' AS BLOB),0,0)"
            } else {
                "INSERT INTO space_mappings VALUES(1,'dest',CAST('target-name' AS BLOB),0,0)"
            },
            [],
        )
        .unwrap();
    }
    fixture
}
pub(in crate::data) fn transfer(scope: i64, operation: u8) -> Request {
    let mut request = edit(scope, operation, None, None);
    request.command = Command::TransferPin(phi_core::pins::TransferRequest {
        scope_generation: Generation::new(4).unwrap(),
        transfer: phi_core::pins::Transfer {
            id: LocalTabId::new("pin-a".into()).unwrap(),
            source: owner(scope),
            target: target(scope),
            partner_hint: None,
            index: 0,
            index_includes_source: false,
        },
    });
    request
}
pub(super) fn row(db: &Connection, id: &str) -> BTreeMap<String, Value> {
    db.query_row("SELECT * FROM tab_rows WHERE local_id=?", [id], |r| {
        (0..r.as_ref().column_count())
            .map(|i| Ok((r.as_ref().column_name(i)?.to_owned(), r.get(i)?)))
            .collect()
    })
    .unwrap()
}
pub(super) fn assets(db: &Connection, id: &str) -> Vec<Vec<Value>> {
    db.prepare("SELECT pane,format,bytes,width,height FROM tab_assets WHERE tab_id=? ORDER BY pane")
        .unwrap()
        .query_map([id], |r| (0..5).map(|i| r.get(i)).collect())
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

pub(super) fn neighbor(db: &Connection, id: &str, lineage: &str, index: i64, rank: &str) {
    let rank = RankValue(phi_core::rank::StoredRank::new(rank.into(), 600).unwrap());
    db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,space_id,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,content_stamp,revision,rank) SELECT ?,3,1,title,url,?,created_at,updated_at,0,'',0,0,0,profile_id,space_ref_kind,space_id,?,0,pin_owner_kind,pin_owner_id,900,0,? FROM tab_rows WHERE local_id='pin-a'",params![id,index,lineage.as_bytes(),rank]).unwrap();
}
pub(super) fn change_baseline(
    db: &Connection,
    id: &str,
    change: impl FnOnce(&mut wire::PinTabEntity),
) {
    let raw: Vec<u8> = db
        .query_row(
            "SELECT server_payload FROM entity_cursors WHERE local_claim=?",
            [id],
            |r| r.get(0),
        )
        .unwrap();
    let mut entity = wire::PhiEntity::decode(&raw).unwrap();
    let Some(wire::EntityKind::PinTab(pin)) = &mut entity.kind else {
        panic!()
    };
    change(pin);
    db.execute(
        "UPDATE entity_cursors SET server_payload=?,reconciled_payload=? WHERE local_claim=?",
        params![entity.encode(), entity.encode(), id],
    )
    .unwrap();
}

#[test]
fn same_owner_reorder_uses_published_rank_and_keeps_claim_content_dates_and_unknowns() {
    for scope in 0..4 {
        let fixture = established(scope, false);
        let db = fixture.connection();
        neighbor(&db, "neighbor-b", "neighbor-b", 1, "aW");
        neighbor(&db, "neighbor-c", "neighbor-c", 2, "aX");
        change_baseline(&db, "pin-a", |pin| {
            pin.rank.as_mut().unwrap().unknown = vec![0x78, 33]
        });
        let original = row(&db, "pin-a");
        assert_eq!(original["rank"], Value::Null);
        let cursor = saved_cursors(&db);
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let mut command = transfer(scope, 205);
        let Command::TransferPin(pin) = &mut command.command else {
            panic!()
        };
        pin.transfer.target = owner(scope);
        pin.transfer.index = 3;
        pin.transfer.index_includes_source = true;
        assert_eq!(
            store.execute_at(store.token(), &command, date()).unwrap(),
            Outcome::Changed(StoreRevision::new(1).unwrap())
        );
        let after = row(&store.db, "pin-a");
        for (column, value) in original {
            if !["rank", "local_index", "updated_at", "revision"].contains(&column.as_str()) {
                assert_eq!(after[&column], value, "{scope} {column}");
            }
        }
        assert_eq!(after["local_index"], Value::Integer(2));
        let rank: RankValue = store
            .db
            .query_row(
                "SELECT rank FROM tab_rows WHERE local_id='pin-a'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(rank.0.legal_value().unwrap() > "aX");
        assert_eq!(rank.0.stamp(), 1123);
        assert_eq!(rank.0.as_wire().unknown, vec![0x78, 33]);
        assert_eq!(saved_cursors(&store.db), cursor);
        command.operation = OperationId::from_bytes([206; 16]);
        assert_eq!(
            store.execute_at(store.token(), &command, date()).unwrap(),
            Outcome::Unchanged(StoreRevision::new(1).unwrap())
        );
        assert_eq!(store.control.state().unwrap().high_water, 1123);
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &command, date()).unwrap(),
            Outcome::Unchanged(StoreRevision::new(1).unwrap())
        );
        assert_eq!(saved_cursors(&store.db), cursor);
    }
}

#[test]
fn hinted_and_reverse_only_pairs_change_only_missing_partner_intents() {
    for hinted in [false, true] {
        for cross_owner in [false, true] {
            let fixture = fixture_target(1, true, true);
            let db = fixture.connection();
            let original_dates: Vec<_> = ["pin-a", "pin-b"]
                .iter()
                .map(|id| {
                    let values = row(&db, id);
                    (
                        values["content_stamp"].clone(),
                        values["content_edited_at"].clone(),
                        values["location_edited_at"].clone(),
                    )
                })
                .collect();
            let cleared = if hinted {
                vec!["pin-a", "pin-b"]
            } else {
                vec!["pin-a"]
            };
            for id in &cleared {
                db.execute(
                    "UPDATE tab_rows SET split_partner=NULL WHERE local_id=?",
                    [id],
                )
                .unwrap();
                change_baseline(&db, id, |pin| {
                    let partner = pin.split_partner_uuid.as_mut().unwrap();
                    partner.value = Some(wire::Scalar::String(String::new()));
                    partner.unknown = vec![0x78, 42];
                });
            }
            let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
            let mut store = Store::open(&mut control, &fixture.path).unwrap();
            let mut command = transfer(1, 207);
            let Command::TransferPin(pin) = &mut command.command else {
                panic!()
            };
            if !cross_owner {
                pin.transfer.target = owner(1);
            }
            if hinted {
                pin.transfer.partner_hint = Some(LocalTabId::new("pin-b".into()).unwrap());
            }
            let result = store.execute_at(store.token(), &command, date()).unwrap();
            let ids = if cross_owner {
                created(result)
            } else {
                assert_eq!(result, Outcome::Changed(StoreRevision::new(1).unwrap()));
                vec![
                    LocalTabId::new("pin-a".into()).unwrap(),
                    LocalTabId::new("pin-b".into()).unwrap(),
                ]
            };
            for (i, id) in ids.iter().enumerate() {
                let values = row(&store.db, id.as_str());
                assert_eq!(
                    (
                        values["content_stamp"].clone(),
                        values["content_edited_at"].clone(),
                        values["location_edited_at"].clone()
                    ),
                    original_dates[i]
                );
                let (partner, intent): (String, Option<ContentIntentValue>) = store
                    .db
                    .query_row(
                        "SELECT split_partner,content_intent FROM tab_rows WHERE local_id=?",
                        [id.as_str()],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .unwrap();
                assert_eq!(partner, ids[1 - i].as_str());
                if i == 0 || hinted {
                    let intent = intent.unwrap().0;
                    assert!(intent.get(Field::Title).is_none());
                    assert!(intent.get(Field::Url).is_none());
                    let split = intent.get(Field::SplitPartner).unwrap();
                    assert_eq!(split.str(), if i == 0 { "other-ǅ" } else { "legacy-ǅ" });
                    assert_eq!(split.updated_at_ms, 1123);
                    assert_eq!(split.unknown, vec![0x78, 42]);
                } else {
                    assert!(intent.is_none());
                }
            }
            let digest = fixture.scan().digest();
            drop(store);
            drop(control);
            let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
            let _store = Store::open(&mut control, &fixture.path).unwrap();
            assert_eq!(fixture.scan().digest(), digest);
        }
    }
}

#[test]
fn transfer_refuses_invalid_scope_owner_hint_and_reserved_target_without_restamping() {
    for case in 0..12 {
        let fixture = fixture_target(1, false, true);
        let db = fixture.connection();
        let mut command = transfer(1, 208);
        let Command::TransferPin(pin) = &mut command.command else {
            panic!()
        };
        let reason = match case {
            0 => {
                pin.scope_generation = Generation::new(3).unwrap();
                Rejection::StaleScope
            }
            1 => {
                pin.transfer.source = Owner::App;
                Rejection::WrongOwner
            }
            2 => {
                pin.transfer.target = Owner::App;
                Rejection::WrongOwner
            }
            3 => {
                pin.transfer.target = Owner::Profile(LocalProfileId::new("absent".into()).unwrap());
                Rejection::UnavailableOwner
            }
            4 => {
                pin.transfer.id = LocalTabId::new("absent".into()).unwrap();
                Rejection::NotFound
            }
            5 => {
                pin.transfer.partner_hint = Some(LocalTabId::new("absent".into()).unwrap());
                Rejection::InvalidState
            }
            6 => {
                pin.transfer.partner_hint = Some(pin.transfer.id.clone());
                Rejection::InvalidState
            }
            7 | 8 => {
                let owner = if case == 7 {
                    PinOwner::Profile("target-name".into())
                } else {
                    PinOwner::Space("target-name".into())
                };
                let key = Key::new("legacy-ǅ".into(), owner).unwrap();
                db.execute("INSERT INTO entity_cursors(kind,identity,owner_uuid,server_id,server_version,comparison_version,pending_tombstone,pending_delete,delete_decided_at,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(4,?,CAST('target-name' AS BLOB),'old-server',7,1,0,1,900,0,0,0,0,0,0,0)",[key.encode()]).unwrap();
                Rejection::InvalidState
            }
            9 => {
                let id = phi_core::ids::generate_local_tab_id(command.store, command.operation, 0);
                db.execute(
                    "INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,pin_dormant,parent_id,revision) SELECT ?,1,source_type,title,url,1,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,0,parent_id,0 FROM tab_rows WHERE local_id='a'",
                    [id.as_str()],
                )
                .unwrap();
                Rejection::InvalidState
            }
            10 => {
                neighbor(&db, "target-pin", "legacy-ǆ", 1, "aW");
                db.execute("UPDATE tab_rows SET profile_id='Target',pin_owner_id='Target' WHERE local_id='target-pin'",[]).unwrap();
                Rejection::InvalidState
            }
            _ => {
                db.execute(
                    "UPDATE profiles SET availability=1 WHERE local_id='Target'",
                    [],
                )
                .unwrap();
                Rejection::UnavailableOwner
            }
        };
        let original = row(&db, "pin-a");
        let cursors = saved_cursors(&db);
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let result = Outcome::Rejected {
            revision: StoreRevision::new(0).unwrap(),
            reason,
        };
        assert_eq!(
            store.execute_at(store.token(), &command, date()).unwrap(),
            result,
            "{case}"
        );
        assert_eq!(
            store.execute_at(store.token(), &command, date()).unwrap(),
            result
        );
        assert_eq!(store.control.state().unwrap().high_water, 900);
        assert_eq!(row(&store.db, "pin-a"), original);
        assert_eq!(saved_cursors(&store.db), cursors);
    }
}

#[test]
fn sqlite_readonly_transfer_keeps_complete_data_and_retry_creates_once() {
    let fixture = fixture_target(1, true, true);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let before = fixture.scan().digest();
    let command = transfer(1, 209);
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
    let result = store.execute_at(store.token(), &command, date()).unwrap();
    assert_eq!(created(result.clone()).len(), 2);
    assert_eq!(
        store.execute_at(store.token(), &command, date()).unwrap(),
        result
    );
}

#[test]
fn inconsistent_or_misplaced_projection_seeds_refuse_mount_without_changing_evidence() {
    for fault in 0..5 {
        let fixture = established(1, false);
        let db = fixture.connection();
        let raw: Vec<u8> = db
            .query_row(
                "SELECT server_payload FROM entity_cursors WHERE kind=4",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let mut entity = wire::PhiEntity::decode(&raw).unwrap();
        let Some(wire::EntityKind::PinTab(pin)) = &mut entity.kind else {
            panic!()
        };
        match fault {
            0 => pin.pin_uuid = "different".into(),
            1 => pin.title = Some(wire::SettingValue::string("different", 900)),
            2 => pin.rank = Some(wire::SettingValue::string("a0", 700)),
            3 => pin.url = Some(wire::SettingValue::string("not a serialized URL", 850)),
            _ => {}
        }
        let seed = PinSeedValue(phi_core::pin_identity::Seed::new(entity.encode()).unwrap());
        db.execute("DELETE FROM entity_cursors WHERE kind=4", [])
            .unwrap();
        db.execute(
            "UPDATE tab_rows SET pin_projection_seed=? WHERE local_id=?",
            params![seed, if fault == 4 { "a" } else { "pin-a" }],
        )
        .unwrap();
        let before = fixture.scan().digest();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let state = control.state().unwrap();
        let checkpoint = control.checkpoint().unwrap();
        assert!(Store::open(&mut control, &fixture.path).is_err(), "{fault}");
        assert_eq!(fixture.scan().digest(), before);
        assert_eq!(control.state().unwrap(), state);
        assert_eq!(control.checkpoint().unwrap(), checkpoint);
    }
}

#[test]
fn never_claimed_pin_transfer_preserves_local_field_intent_without_inventing_seed() {
    let fixture = fixture_target(1, false, true);
    let db = fixture.connection();
    db.execute("DELETE FROM entity_cursors WHERE kind=4", [])
        .unwrap();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    store
        .execute_at(
            store.token(),
            &edit(1, 210, Some("local edit"), None),
            date(),
        )
        .unwrap();
    let original = row(&store.db, "pin-a");
    let command = transfer(1, 211);
    let id = created(store.execute_at(store.token(), &command, date()).unwrap())[0].clone();
    let after = row(&store.db, id.as_str());
    for key in [
        "title",
        "url",
        "content_intent",
        "content_stamp",
        "content_edited_at",
        "location_edited_at",
        "pin_lineage",
    ] {
        assert_eq!(after[key], original[key], "{key}");
    }
    assert_eq!(after["pin_projection_seed"], Value::Null);
    let (published, deleted): (i64, i64) = store
        .db
        .query_row(
            "SELECT pending_delete,deleted_before_publish FROM entity_cursors WHERE kind=4",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((published, deleted), (0, 1));
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let _store = Store::open(&mut control, &fixture.path).unwrap();
}

#[test]
fn cross_owner_pin_moves_preserve_complete_rows_assets_seeds_and_original_server_history() {
    for scope in 1..4 {
        for pair in [false, true] {
            for mapped in [false, true] {
                let fixture = fixture_target(scope, pair, mapped);
                let db = fixture.connection();
                let source = if pair {
                    vec!["pin-a", "pin-b"]
                } else {
                    vec!["pin-a"]
                };
                let before: Vec<_> = source.iter().map(|id| row(&db, id)).collect();
                let pictures: Vec<_> = source.iter().map(|id| assets(&db, id)).collect();
                let cursor_before = saved_cursors(&db);
                let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
                let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
                let mut store = Store::open(&mut control, &fixture.path).unwrap();
                let command = transfer(scope, 200);
                store.failure = Some(Failure::Commit);
                assert_eq!(
                    store.execute_at(store.token(), &command, date()),
                    Err(Error::CommitOutcomeUnknown)
                );
                drop(store);
                drop(control);
                let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
                let mut store = Store::open(&mut control, &fixture.path).unwrap();
                let result = store.execute_at(store.token(), &command, date()).unwrap();
                let ids = created(result.clone());
                assert_eq!(ids.len(), source.len());
                for (i, id) in ids.iter().enumerate() {
                    let after = row(&store.db, id.as_str());
                    for (field, value) in &before[i] {
                        if ![
                            "local_id",
                            "profile_id",
                            "space_ref_kind",
                            "space_id",
                            "pin_owner_kind",
                            "pin_owner_id",
                            "revision",
                            "split_partner",
                            "rank",
                            "updated_at",
                            "pin_projection_seed",
                        ]
                        .contains(&field.as_str())
                        {
                            assert_eq!(&after[field], value, "scope {scope}/{field}");
                        }
                    }
                    assert_eq!(assets(&store.db, id.as_str()), pictures[i]);
                    let seed: PinSeedValue = store
                        .db
                        .query_row(
                            "SELECT pin_projection_seed FROM tab_rows WHERE local_id=?",
                            [id.as_str()],
                            |r| r.get(0),
                        )
                        .unwrap();
                    assert_eq!(
                        seed.0.key().lineage(),
                        if i == 0 { "legacy-ǅ" } else { "other-ǅ" }
                    );
                    assert_eq!(seed.0.entity().unknown, vec![0x78, 22]);
                    let Some(wire::EntityKind::PinTab(pin)) = &seed.0.entity().kind else {
                        panic!()
                    };
                    assert_eq!(pin.unknown, vec![0x78, 21]);
                    assert_eq!(pin.title.as_ref().unwrap().unknown, vec![0x78, 20]);
                    assert_eq!(pin.title.as_ref().unwrap().updated_at_ms, 900);
                    if pair {
                        assert_eq!(
                            after["split_partner"],
                            Value::Text(ids[1 - i].as_str().into())
                        );
                    }
                }
                let after = saved_cursors(&store.db);
                assert_eq!(after.len(), cursor_before.len());
                for (old, new) in cursor_before.iter().zip(&after) {
                    for column in [1, 2, 3, 4, 5, 12] {
                        assert_eq!(new[column], old[column]);
                    }
                    assert_eq!(new[9], Value::Null);
                    assert_eq!(new[16], Value::Integer(1));
                    assert_eq!(new[17], Value::Integer(1123));
                }
                assert_eq!(
                    store
                        .db
                        .query_row(
                            "SELECT count(*) FROM tab_rows WHERE local_id IN ('pin-a','pin-b')",
                            [],
                            |r| r.get::<_, i64>(0)
                        )
                        .unwrap(),
                    0
                );
                let persisted = fixture.scan().digest();
                assert_eq!(
                    store.execute_at(store.token(), &command, date()).unwrap(),
                    result
                );
                assert_eq!(fixture.scan().digest(), persisted);
            }
        }
    }
}

#[test]
fn unclaimed_transfer_chains_preserve_source_seed_pending_fields_and_later_field_unknowns() {
    let fixture = fixture_target(1, false, false);
    let db = fixture.connection();
    let raw: Vec<u8> = db
        .query_row(
            "SELECT server_payload FROM entity_cursors WHERE kind=4",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let mut pending = wire::PhiEntity::decode(&raw).unwrap();
    let Some(wire::EntityKind::PinTab(pin)) = &mut pending.kind else {
        panic!()
    };
    pin.title = Some(wire::SettingValue {
        value: Some(wire::Scalar::String("pending".into())),
        updated_at_ms: 1000,
        unknown: vec![0x78, 99],
    });
    db.execute(
        "UPDATE entity_cursors SET pending_outbound=? WHERE kind=4",
        [pending.encode()],
    )
    .unwrap();
    db.execute(
        "UPDATE tab_rows SET title='pending',content_stamp=1000 WHERE local_id='pin-a'",
        [],
    )
    .unwrap();
    db.execute(
        "INSERT INTO profiles VALUES('Third','third-guid',NULL,NULL,NULL,0,0,0)",
        [],
    )
    .unwrap();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let first = created(
        store
            .execute_at(store.token(), &transfer(1, 201), date())
            .unwrap(),
    )[0]
    .clone();
    let seed: PinSeedValue = store
        .db
        .query_row(
            "SELECT pin_projection_seed FROM tab_rows WHERE local_id=?",
            [first.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    let Some(wire::EntityKind::PinTab(pin)) = &seed.0.entity().kind else {
        panic!()
    };
    assert_eq!(pin.title.as_ref().unwrap().str(), "pending");
    assert_eq!(pin.title.as_ref().unwrap().updated_at_ms, 1000);
    assert_eq!(pin.title.as_ref().unwrap().unknown, vec![0x78, 20]);
    let mut next = transfer(1, 202);
    let Command::TransferPin(m) = &mut next.command else {
        panic!()
    };
    m.transfer.id = first;
    m.transfer.source = target(1);
    m.transfer.target = Owner::Profile(LocalProfileId::new("Third".into()).unwrap());
    let second = created(store.execute_at(store.token(), &next, date()).unwrap())[0].clone();
    let after: PinSeedValue = store
        .db
        .query_row(
            "SELECT pin_projection_seed FROM tab_rows WHERE local_id=?",
            [second.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(after, seed);
    let mut change = edit(1, 203, Some("later"), None);
    let Command::EditPin(e) = &mut change.command else {
        panic!()
    };
    e.id = second.clone();
    e.owner = Owner::Profile(LocalProfileId::new("Third".into()).unwrap());
    store.execute_at(store.token(), &change, date()).unwrap();
    let intent: ContentIntentValue = store
        .db
        .query_row(
            "SELECT content_intent FROM tab_rows WHERE local_id=?",
            [second.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(intent.0.get(Field::Title).unwrap().unknown, vec![0x78, 20]);
    assert_eq!(intent.0.get(Field::Title).unwrap().updated_at_ms, 1125);
    let persisted = fixture.scan().digest();
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let _store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(fixture.scan().digest(), persisted);
}

#[test]
fn every_pin_transfer_boundary_rolls_back_source_target_assets_seeds_and_receipt() {
    for failure in [
        Failure::Reservation,
        Failure::PinRow(0),
        Failure::PinRow(1),
        Failure::Asset(0),
        Failure::Asset(1),
        Failure::PinLink(0),
        Failure::PinLink(1),
        Failure::PinIntent(0),
        Failure::PinIntent(1),
        Failure::PinCursor(0),
        Failure::PinCursor(1),
        Failure::DeleteRow(0),
        Failure::DeleteRow(1),
        Failure::MoveRow(0),
        Failure::MoveRow(1),
        Failure::Sequence,
        Failure::Receipt,
    ] {
        let fixture = fixture_target(1, true, true);
        let before = fixture.scan().digest();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let command = transfer(1, 204);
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
        let result = store.execute_at(store.token(), &command, date()).unwrap();
        assert_eq!(created(result.clone()).len(), 2);
        assert_eq!(
            store.execute_at(store.token(), &command, date()).unwrap(),
            result
        );
        assert_eq!(store.control.state().unwrap().high_water, 1124);
    }
}
