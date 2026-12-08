use super::transfer::{assets, change_baseline, neighbor, row};
use super::*;
use crate::values::PinSeedValue;
use phi_core::{bookmarks::editing::Patch, pin_identity::Seed, pins::SetPinSplit};
use rusqlite::types::Value;

fn split(scope: i64, operation: u8, partner: Option<&str>, layout: Patch<String>) -> Request {
    let mut request = edit(scope, operation, None, None);
    request.command = Command::SetPinSplit(SetPinSplit {
        panes: Vec::new(),
        id: LocalTabId::new("pin-a".into()).unwrap(),
        owner: owner(scope),
        scope_generation: Generation::new(4).unwrap(),
        partner: partner.map(|s| LocalTabId::new(s.into()).unwrap()),
        layout,
    });
    request
}
fn two_pairs(scope: i64, state: u8) -> Fixture {
    let fixture = established(scope, true);
    let db = fixture.connection();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    for (id, lineage, partner, partner_lineage, index) in [
        ("pin-c", "Third-ǅ", "pin-d", "fourth-ǅ", 2),
        ("pin-d", "Fourth-ǅ", "pin-c", "third-ǅ", 3),
    ] {
        neighbor(&db, id, lineage, index, "aX");
        db.execute(
            "UPDATE tab_rows SET split_partner=?,layout='vertical' WHERE local_id=?",
            params![partner, id],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tab_assets VALUES(?,0,0,?,NULL,NULL)",
            params![id, vec![index as u8, 55, 0]],
        )
        .unwrap();
        let raw: Vec<u8> = db
            .query_row(
                "SELECT server_payload FROM entity_cursors WHERE local_claim='pin-a'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let mut entity = wire::PhiEntity::decode(&raw).unwrap();
        let Some(wire::EntityKind::PinTab(pin)) = &mut entity.kind else {
            panic!()
        };
        pin.pin_uuid = if id == "pin-c" {
            "third-ǅ"
        } else {
            "fourth-ǅ"
        }
        .into();
        pin.split_partner_uuid = Some(wire::SettingValue::string(partner_lineage, 800));
        pin.rank = Some(wire::SettingValue::string("aX", 700));
        let key = Key::from_entity(pin).unwrap();
        db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,reconciled_payload,comparison_version,local_claim,owner_uuid,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(4,?,?,7,?,?,1,?,?,0,0,0,0,0,0,0,0,0)",params![key.encode(),format!("server-{id}"),entity.encode(),entity.encode(),id,key.owner_key().as_bytes()]).unwrap();
    }
    db.execute("UPDATE tab_rows SET layout='vertical' WHERE row_kind=3", [])
        .unwrap();
    for (i, id) in ["pin-a", "pin-b", "pin-c", "pin-d"].iter().enumerate() {
        change_baseline(&db, id, |pin| {
            pin.split_partner_uuid.as_mut().unwrap().unknown = vec![0x78, 50 + i as u8]
        });
        if state == 1 {
            let raw: Vec<u8> = db
                .query_row(
                    "SELECT server_payload FROM entity_cursors WHERE local_claim=?",
                    [id],
                    |r| r.get(0),
                )
                .unwrap();
            db.execute(
                "UPDATE tab_rows SET pin_projection_seed=? WHERE local_id=?",
                params![PinSeedValue(Seed::new(raw).unwrap()), id],
            )
            .unwrap();
        }
    }
    if state != 0 {
        db.execute("DELETE FROM entity_cursors WHERE kind=4", [])
            .unwrap();
    }
    db.execute_batch("COMMIT").unwrap();
    fixture
}

#[test]
fn reassignment_changes_the_whole_component_preserving_rows_assets_claims_and_seeds() {
    let ids = ["pin-a", "pin-b", "pin-c", "pin-d"];
    for scope in 0..4 {
        for state in 0..3 {
            let fixture = two_pairs(scope, state);
            let db = fixture.connection();
            let originals: Vec<_> = ids.iter().map(|id| row(&db, id)).collect();
            let pictures: Vec<_> = ids.iter().map(|id| assets(&db, id)).collect();
            let cursors = saved_cursors(&db);
            let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
            let mut store = Store::open(&mut control, &fixture.path).unwrap();
            let command = split(scope, 220, Some("pin-c"), Patch::Set("horizontal".into()));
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
            for (i, id) in ids.iter().enumerate() {
                let after = row(&store.db, id);
                for (field, value) in &originals[i] {
                    if ![
                        "split_partner",
                        "layout",
                        "content_intent",
                        "updated_at",
                        "revision",
                    ]
                    .contains(&field.as_str())
                    {
                        assert_eq!(&after[field], value, "{scope} {state} {id} {field}");
                    }
                }
                assert_eq!(assets(&store.db, id), pictures[i]);
                assert_eq!(
                    after["split_partner"],
                    match i {
                        0 => Value::Text("pin-c".into()),
                        2 => Value::Text("pin-a".into()),
                        _ => Value::Null,
                    }
                );
                assert_eq!(
                    after["layout"],
                    if i == 0 || i == 2 {
                        Value::Text("horizontal".into())
                    } else {
                        Value::Null
                    }
                );
                let intent: ContentIntentValue = store
                    .db
                    .query_row(
                        "SELECT content_intent FROM tab_rows WHERE local_id=?",
                        [id],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert!(intent.0.get(Field::Title).is_none());
                assert!(intent.0.get(Field::Url).is_none());
                let partner = intent.0.get(Field::SplitPartner).unwrap();
                assert_eq!(
                    partner.str(),
                    match (i, state) {
                        (0, 2) => "third-ǆ",
                        (0, _) => "third-ǅ",
                        (2, 2) => "legacy-ǆ",
                        (2, _) => "legacy-ǅ",
                        _ => "",
                    }
                );
                assert_eq!(partner.updated_at_ms, 1123);
                assert_eq!(
                    partner.unknown,
                    if state == 2 {
                        vec![]
                    } else {
                        vec![0x78, 50 + i as u8]
                    }
                );
            }
            assert_eq!(saved_cursors(&store.db), cursors);
            let digest = fixture.scan().digest();
            assert_eq!(
                store.execute_at(store.token(), &command, date()).unwrap(),
                Outcome::Changed(StoreRevision::new(1).unwrap())
            );
            assert_eq!(fixture.scan().digest(), digest);
        }
    }
}

#[test]
fn layout_only_changes_and_noops_preserve_content_intent_and_logical_clock() {
    let fixture = established(1, true);
    let db = fixture.connection();
    let original: Vec<_> = ["pin-a", "pin-b"].iter().map(|id| row(&db, id)).collect();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let mut command = split(1, 221, Some("pin-b"), Patch::Set("horizontal".into()));
    assert_eq!(
        store.execute_at(store.token(), &command, date()).unwrap(),
        Outcome::Changed(StoreRevision::new(1).unwrap())
    );
    // Slice 6 (was: a layout-only change of a pair is local, no stamp): the
    // orientation is the synced `split_layout`, stamped as a `SplitLayout`
    // intent; nothing else of either row changes.
    let stamped = store.control.state().unwrap().high_water;
    assert!(stamped > 900);
    for (i, id) in ["pin-a", "pin-b"].iter().enumerate() {
        let after = row(&store.db, id);
        for (key, value) in &original[i] {
            if !["layout", "updated_at", "revision", "content_intent"].contains(&key.as_str()) {
                assert_eq!(&after[key], value, "{key}");
            }
        }
    }
    command.operation = OperationId::from_bytes([222; 16]);
    assert_eq!(
        store.execute_at(store.token(), &command, date()).unwrap(),
        Outcome::Unchanged(StoreRevision::new(1).unwrap())
    );
    assert_eq!(store.control.state().unwrap().high_water, stamped);
    let original_receipt = store.receipt(store.token(), command.operation).unwrap();
    let Command::SetPinSplit(c) = &mut command.command else {
        panic!()
    };
    c.layout = Patch::Clear;
    assert_eq!(
        store.execute_at(store.token(), &command, date()),
        Err(Error::OperationIdConflict)
    );
    assert_eq!(
        store.receipt(store.token(), command.operation).unwrap(),
        original_receipt
    );
}

#[test]
fn reverse_only_unpairing_and_new_pairing_keep_other_field_stamps() {
    for unpair in [false, true] {
        let fixture = established(1, true);
        let db = fixture.connection();
        db.execute(
            "UPDATE tab_rows SET split_partner=NULL WHERE local_id='pin-a'",
            [],
        )
        .unwrap();
        change_baseline(&db, "pin-a", |p| {
            p.split_partner_uuid = Some(wire::SettingValue::string("", 800))
        });
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        store
            .execute_at(
                store.token(),
                &edit(1, 223, Some("new title"), None),
                date(),
            )
            .unwrap();
        let before = intents(&store.db);
        let command = split(
            1,
            224,
            if unpair { None } else { Some("pin-b") },
            Patch::Keep,
        );
        assert_eq!(
            store.execute_at(store.token(), &command, date()).unwrap(),
            Outcome::Changed(StoreRevision::new(2).unwrap())
        );
        let after = intents(&store.db);
        assert_eq!(after.get(Field::Title), before.get(Field::Title));
        assert_eq!(after.get(Field::Url), before.get(Field::Url));
        assert_eq!(
            after.get(Field::SplitPartner).map(|v| v.updated_at_ms),
            if unpair { None } else { Some(1124) }
        );
        let changed_id = if unpair { "pin-b" } else { "pin-a" };
        let changed: ContentIntentValue = store
            .db
            .query_row(
                "SELECT content_intent FROM tab_rows WHERE local_id=?",
                [changed_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            changed.0.get(Field::SplitPartner).unwrap().str(),
            if unpair { "" } else { "other-ǅ" }
        );
        let persisted = fixture.scan().digest();
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let _store = Store::open(&mut control, &fixture.path).unwrap();
        assert_eq!(fixture.scan().digest(), persisted);
    }
}

#[test]
fn every_split_transaction_failure_rolls_back_all_four_rows_and_receipt() {
    let mut failures = vec![Failure::Reservation, Failure::Sequence, Failure::Receipt];
    for index in 0..4 {
        failures.push(Failure::PinRow(index));
        failures.push(Failure::PinIntent(index));
    }
    for failure in failures {
        let fixture = two_pairs(1, 0);
        let before = fixture.scan().digest();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let command = split(1, 225, Some("pin-c"), Patch::Keep);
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
        assert_eq!(result, Outcome::Changed(StoreRevision::new(1).unwrap()));
        assert_eq!(
            store.execute_at(store.token(), &command, date()).unwrap(),
            result
        );
        assert_eq!(store.control.state().unwrap().high_water, 1124);
    }
}

#[test]
fn split_refusals_and_actual_sqlite_write_failure_do_not_change_relationship_evidence() {
    let fixture = established(1, true);
    let db = fixture.connection();
    let original = vec![row(&db, "pin-a"), row(&db, "pin-b")];
    let cursors = saved_cursors(&db);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    for case in 0..6 {
        let mut command = split(1, 230 + case, Some("pin-b"), Patch::Keep);
        let Command::SetPinSplit(c) = &mut command.command else {
            panic!()
        };
        let reason = match case {
            0 => {
                c.scope_generation = Generation::new(3).unwrap();
                Rejection::StaleScope
            }
            1 => {
                c.owner = Owner::App;
                Rejection::WrongOwner
            }
            2 => {
                c.id = LocalTabId::new("absent".into()).unwrap();
                Rejection::NotFound
            }
            3 => {
                c.partner = Some(LocalTabId::new("absent".into()).unwrap());
                Rejection::NotFound
            }
            4 => {
                c.partner = Some(c.id.clone());
                Rejection::InvalidState
            }
            _ => {
                c.partner = None;
                c.layout = Patch::Set("vertical".into());
                Rejection::InvalidState
            }
        };
        let result = Outcome::Rejected {
            revision: StoreRevision::new(0).unwrap(),
            reason,
        };
        assert_eq!(
            store.execute_at(store.token(), &command, date()).unwrap(),
            result
        );
        assert_eq!(
            store.execute_at(store.token(), &command, date()).unwrap(),
            result
        );
    }
    assert_eq!(store.control.state().unwrap().high_water, 900);
    assert_eq!(
        vec![row(&store.db, "pin-a"), row(&store.db, "pin-b")],
        original
    );
    assert_eq!(saved_cursors(&store.db), cursors);
    let before = fixture.scan().digest();
    let command = split(1, 236, None, Patch::Keep);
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
    assert_eq!(
        store.execute_at(store.token(), &command, date()).unwrap(),
        Outcome::Changed(StoreRevision::new(1).unwrap())
    );
}

#[test]
fn split_cannot_rewire_another_owner_or_bypass_unavailable_owner_on_a_noop() {
    for unavailable in [false, true] {
        let fixture = established(1, true);
        let db = fixture.connection();
        let partner = if unavailable {
            db.execute(
                "UPDATE profiles SET availability=1 WHERE local_id='Default'",
                [],
            )
            .unwrap();
            "pin-b"
        } else {
            db.execute(
                "INSERT INTO profiles VALUES('Other','other-guid',NULL,NULL,NULL,0,0,0)",
                [],
            )
            .unwrap();
            neighbor(&db, "foreign", "foreign", 0, "aX");
            db.execute("UPDATE tab_rows SET profile_id='Other',pin_owner_id='Other' WHERE local_id='foreign'",[]).unwrap();
            "foreign"
        };
        let originals = [row(&db, "pin-a"), row(&db, "pin-b")];
        let cursors = saved_cursors(&db);
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let command = split(1, 237, Some(partner), Patch::Keep);
        assert_eq!(
            store.execute_at(store.token(), &command, date()).unwrap(),
            Outcome::Rejected {
                revision: StoreRevision::new(0).unwrap(),
                reason: if unavailable {
                    Rejection::UnavailableOwner
                } else {
                    Rejection::WrongOwner
                }
            }
        );
        assert_eq!(
            [row(&store.db, "pin-a"), row(&store.db, "pin-b")],
            originals
        );
        assert_eq!(saved_cursors(&store.db), cursors);
        assert_eq!(store.control.state().unwrap().high_water, 900);
    }
}

#[test]
fn mount_reseeds_from_split_intent_above_the_preserved_title_url_stamp() {
    let fixture = established(1, true);
    let db = fixture.connection();
    let mut intent = Intents::default();
    intent
        .edit(Field::SplitPartner, String::new(), 5000, None)
        .unwrap();
    db.execute(
        "UPDATE tab_rows SET split_partner=NULL,layout=NULL,content_intent=? WHERE row_kind=3",
        [ContentIntentValue(intent)],
    )
    .unwrap();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    assert!(control.state().unwrap().high_water < 5000);
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(store.control.state().unwrap().high_water, 5000);
    assert_eq!(
        row(&store.db, "pin-a")["content_stamp"],
        Value::Integer(900)
    );
    let command = edit(1, 238, Some("after split"), None);
    store.execute_at(store.token(), &command, date()).unwrap();
    assert_eq!(
        intents(&store.db).get(Field::Title).unwrap().updated_at_ms,
        5001
    );
    assert_eq!(
        intents(&store.db)
            .get(Field::SplitPartner)
            .unwrap()
            .updated_at_ms,
        5000
    );
}
