use super::*;
use crate::pin_repairs::{ArrivalDisposition as D, ArrivalHold as H};

pub(super) fn prepare(db: &mut Connection) -> Record {
    let mut local = intents(db);
    local.edit(Field::Title, "é".into(), 8000, None).unwrap();
    db.execute(
        "UPDATE tab_rows SET content_intent=?,content_stamp=8000 WHERE local_id='pin-a'",
        [ContentIntentValue(local)],
    )
    .unwrap();
    let old = supported(db);
    let key = old.component().sources[0].identity.clone();
    let baseline = wire::PhiEntity {
        kind: Some(wire::EntityKind::PinTab(wire::PinTabEntity {
            pin_uuid: key.lineage().into(),
            owner: key.owner().clone(),
            title: Some(wire::SettingValue::string("é", 50)),
            url: Some(wire::SettingValue::string("https://pin.test/", 60)),
            split_partner_uuid: Some(wire::SettingValue::string("", 40)),
            rank: Some(wire::SettingValue::string("V", 20)),
            source: 3,
            created_at_ms: 50,
            split_pane_uuids: None,
            split_layout: None,
            unknown: vec![0x78, 3],
        })),
        unknown: vec![0x78, 4],
    }
    .encode();
    db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,reconciled_payload,comparison_version,local_claim,owner_uuid,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(4,?,'server:opaque'||char(0)||'id',5,?,?,1,'pin-a',?,0,0,0,0,0,0,0,0,0)",params![key.encode(),baseline,baseline,key.owner_key().as_bytes()]).unwrap();
    change_arrival(&old, |p| {
        p.rank = Some(wire::SettingValue::string("bV", 7000));
        p.url = Some(wire::SettingValue::string("https://remote.test/", 7001));
        p.title.as_mut().unwrap().unknown = vec![0x78, 99];
        p.split_partner_uuid = Some(wire::SettingValue::string("", 40));
        p.created_at_ms = 40;
        p.source = 2;
    })
}

fn change_arrival(old: &Record, change: impl FnOnce(&mut wire::PinTabEntity)) -> Record {
    let mut evidence = old.evidence().to_vec();
    let mut component = old.component().clone();
    let payload = evidence
        .iter_mut()
        .find(|e| e.kind == EvidenceKind::IncomingPayload)
        .unwrap();
    let mut entity = wire::PhiEntity::decode(&payload.bytes).unwrap();
    let Some(wire::EntityKind::PinTab(pin)) = &mut entity.kind else {
        panic!()
    };
    change(pin);
    let signature = a::Signature::new(
        wire::value(&pin.title).str().into(),
        wire::value(&pin.url).str().into(),
        Some(wire::value(&pin.split_partner_uuid).str().into()),
    );
    payload.bytes = entity.encode();
    component.pins[0].arrivals[0].payload_digest = Sha256::digest(&payload.bytes).into();
    component.pins[0].arrivals[0].signature = signature;
    Record::new(old.store(), old.case(), old.view(), component, evidence).unwrap()
}

#[test]
fn pending_split_projection_preserves_the_waiting_field_during_a_later_content_merge() {
    let f = fixture(0);
    let mut db = f.connection();
    let record = prepare(&mut db);
    let raw: Vec<u8> = db
        .query_row(
            "SELECT reconciled_payload FROM entity_cursors WHERE kind=4",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let mut envelope = wire::PhiEntity::decode(&raw).unwrap();
    let Some(wire::EntityKind::PinTab(pin)) = &mut envelope.kind else {
        panic!()
    };
    pin.split_partner_uuid = Some(wire::SettingValue::string("waiting-partner", 9000));
    let raw = envelope.encode();
    db.execute("UPDATE entity_cursors SET server_payload=?1,reconciled_payload=?1,pending_partner_lineage=CAST('waiting-partner' AS BLOB) WHERE kind=4",[raw]).unwrap();
    stage(&mut db, &record);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan().digest();
    let preview = store
        .preview_pin_repair_arrivals(store.token(), case_id())
        .unwrap()
        .unwrap();
    let D::Merge { result, .. } = &preview.arrivals[0].disposition else {
        panic!("{:?}", preview.arrivals)
    };
    let Some(wire::EntityKind::PinTab(pin)) = &result.reconciled.entity().kind else {
        panic!()
    };
    assert_eq!(
        wire::value(&pin.split_partner_uuid).str(),
        "waiting-partner"
    );
    assert_eq!(wire::value(&pin.split_partner_uuid).updated_at_ms, 9000);
    assert_eq!(wire::value(&pin.url).str(), "https://remote.test/");
    assert_eq!(result.high_water, 9000);
    assert_eq!(f.scan().digest(), before);
}

#[test]
fn retained_arrival_preview_merges_current_intent_without_writing_or_releasing_the_case() {
    for decided in [false, true] {
        let f = fixture(0);
        let mut db = f.connection();
        let record = prepare(&mut db);
        stage(&mut db, &record);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if decided {
            let request = super::decisions::command(&record, 160, true);
            store.execute_at(store.token(), &request, date()).unwrap();
        }
        let before = f.scan().digest();
        let clock = store.control.state().unwrap().high_water;
        let saved = store.inspect_pin_repair(store.token(), case_id()).unwrap();
        let preview = store
            .preview_pin_repair_arrivals(store.token(), case_id())
            .unwrap()
            .unwrap();
        assert_eq!(
            (preview.case, preview.evidence_digest, preview.generation),
            (case_id(), record.digest(), record.context().generation)
        );
        assert_eq!(preview.view.get(), if decided { 2 } else { 1 });
        assert_eq!(preview.arrivals.len(), 1);
        let D::Merge {
            row,
            row_revision,
            result,
        } = &preview.arrivals[0].disposition
        else {
            panic!("{:?}", preview.arrivals)
        };
        assert_eq!(row, &id("pin-a"));
        assert_eq!(row_revision.get(), 0);
        assert_eq!(
            result.server.payload(),
            record
                .evidence()
                .iter()
                .find(|e| e.kind == EvidenceKind::IncomingPayload)
                .unwrap()
                .bytes
        );
        assert!(result.owes_publication);
        assert_eq!(result.high_water, 8000);
        let Some(wire::EntityKind::PinTab(pin)) = &result.reconciled.entity().kind else {
            panic!()
        };
        assert_eq!(pin.title.as_ref().unwrap().updated_at_ms, 8000);
        assert_eq!(pin.title.as_ref().unwrap().unknown, vec![0x78, 99]);
        assert_eq!(pin.url.as_ref().unwrap().str(), "https://remote.test/");
        assert_eq!(pin.rank.as_ref().unwrap().str(), "bV");
        assert_eq!((pin.source, pin.created_at_ms), (2, 40));
        assert_eq!(f.scan().digest(), before);
        assert_eq!(store.control.state().unwrap().high_water, clock);
        assert_eq!(
            store.inspect_pin_repair(store.token(), case_id()).unwrap(),
            saved
        );
        let old_token = store.token();
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.preview_pin_repair_arrivals(old_token, case_id()),
            Err(Error::StaleSession)
        );
        assert_eq!(
            store
                .preview_pin_repair_arrivals(store.token(), case_id())
                .unwrap(),
            Some(preview)
        );
        expect_repair(&mut store, &edit(0, 161, Some("still gated"), None));
    }
}

#[test]
fn preview_never_steals_a_cursor_or_treats_invalid_or_contradictory_bytes_as_applied() {
    for schedule in 0..8 {
        let f = fixture(0);
        let mut db = f.connection();
        let mut record = prepare(&mut db);
        let expected = match schedule {
            0 => {
                db.execute(
                    "UPDATE entity_cursors SET server_id='different' WHERE kind=4",
                    [],
                )
                .unwrap();
                D::Retained(H::ServerAssociationChanged)
            }
            1 => {
                db.execute(
                    "UPDATE entity_cursors SET server_version=7 WHERE kind=4",
                    [],
                )
                .unwrap();
                D::Retained(H::ContradictoryVersion)
            }
            2 => {
                db.execute(
                    "UPDATE entity_cursors SET server_version=9 WHERE kind=4",
                    [],
                )
                .unwrap();
                D::Superseded
            }
            3 => {
                db.execute(
                    "UPDATE entity_cursors SET server_id=NULL,server_version=0 WHERE kind=4",
                    [],
                )
                .unwrap();
                D::Retained(H::UnestablishedIdentity)
            }
            4 => {
                db.execute(
                    "UPDATE entity_cursors SET local_claim=NULL WHERE kind=4",
                    [],
                )
                .unwrap();
                D::Retained(H::UnestablishedIdentity)
            }
            5 => {
                db.execute("DELETE FROM entity_cursors WHERE kind=4", [])
                    .unwrap();
                D::Retained(H::UnestablishedIdentity)
            }
            6 => {
                record = change_arrival(&record, |p| {
                    p.rank = Some(wire::SettingValue::string("invalid rank", 7000))
                });
                D::Retained(H::UnsupportedPayload)
            }
            _ => {
                record = change_arrival(&record, |p| {
                    p.url = Some(wire::SettingValue::string("http://[", 7001))
                });
                D::Retained(H::UnsupportedPayload)
            }
        };
        stage(&mut db, &record);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        if schedule == 4 {
            // Existing admission already refuses a live unclaimed row beside
            // another cursor's retained history. Preview cannot weaken it.
            let before = f.scan().digest();
            assert!(matches!(
                Store::open(&mut control, &f.path),
                Err(Error::UnsupportedState)
            ));
            assert_eq!(f.scan().digest(), before);
            continue;
        }
        let store = Store::open(&mut control, &f.path)
            .unwrap_or_else(|e| panic!("schedule {schedule}: {e:?}"));
        let before = f.scan().digest();
        let preview = store
            .preview_pin_repair_arrivals(store.token(), case_id())
            .unwrap()
            .unwrap();
        assert_eq!(
            preview.arrivals[0].disposition, expected,
            "schedule {schedule}"
        );
        assert_eq!(f.scan().digest(), before);
    }
}

#[test]
fn multi_version_arrivals_are_evaluated_together_and_input_order_cannot_select_a_server() {
    for reversed in [false, true] {
        for changed_id in [false, true] {
            let f = fixture(0);
            let mut db = f.connection();
            let old = prepare(&mut db);
            let mut component = old.component().clone();
            let mut evidence = old.evidence().to_vec();
            let original = component.pins[0].arrivals[0].clone();
            let mut next = original.clone();
            next.version = ServerVersion::new(8).unwrap();
            if changed_id {
                next.server_id = ServerEntityId::new("replacement server".into()).unwrap();
            }
            for item in old
                .evidence()
                .iter()
                .filter(|e| e.key == repairs::arrival_key(&original))
            {
                let mut item = item.clone();
                item.key = repairs::arrival_key(&next);
                evidence.push(item);
            }
            component.pins[0].arrivals.push(next);
            if reversed {
                component.pins[0].arrivals.reverse();
                evidence.reverse();
            }
            let record =
                Record::new(old.store(), old.case(), old.view(), component, evidence).unwrap();
            stage(&mut db, &record);
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let store = Store::open(&mut control, &f.path).unwrap();
            let preview = store
                .preview_pin_repair_arrivals(store.token(), case_id())
                .unwrap()
                .unwrap();
            assert_eq!(preview.arrivals.len(), 2);
            if changed_id {
                assert!(
                    preview
                        .arrivals
                        .iter()
                        .all(|a| a.disposition == D::Retained(H::ServerAssociationChanged))
                );
            } else {
                assert_eq!(preview.arrivals[0].disposition, D::Superseded);
                assert_eq!(preview.arrivals[1].arrival.version.get(), 8);
                assert!(matches!(preview.arrivals[1].disposition, D::Merge { .. }));
            }
        }
    }
}

#[test]
fn equal_version_encoder_order_is_not_a_conflict_and_unprojectable_dates_stay_retained() {
    for overflow in [false, true] {
        let f = fixture(0);
        let mut db = f.connection();
        if overflow {
            db.execute(
                "UPDATE tab_rows SET created_at=? WHERE local_id='pin-a'",
                [TimestampValue(
                    LocalTimestamp::from_apple_reference_bits(f64::MAX.to_bits()).unwrap(),
                )],
            )
            .unwrap();
        }
        let record = prepare(&mut db);
        let incoming = &record
            .evidence()
            .iter()
            .find(|e| e.kind == EvidenceKind::IncomingPayload)
            .unwrap()
            .bytes;
        let entity = wire::PhiEntity::decode(incoming).unwrap();
        let n = entity.unknown.len();
        assert!(n > 0);
        let mut reordered = incoming[incoming.len() - n..].to_vec();
        reordered.extend_from_slice(&incoming[..incoming.len() - n]);
        assert_ne!(&reordered, incoming);
        assert_eq!(wire::PhiEntity::decode(&reordered).unwrap(), entity);
        db.execute(
            "UPDATE entity_cursors SET server_payload=?,server_version=7 WHERE kind=4",
            [reordered],
        )
        .unwrap();
        stage(&mut db, &record);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan().digest();
        let preview = store
            .preview_pin_repair_arrivals(store.token(), case_id())
            .unwrap()
            .unwrap();
        if overflow {
            assert_eq!(
                preview.arrivals[0].disposition,
                D::Retained(H::UnprojectableLocal)
            );
        } else {
            assert!(matches!(preview.arrivals[0].disposition, D::Merge { .. }));
        }
        assert_eq!(f.scan().digest(), before);
    }
}

#[test]
fn preview_revalidates_source_evidence_and_scope_and_respects_fencing() {
    for fault in 0..4 {
        let f = fixture(0);
        let mut db = f.connection();
        let record = prepare(&mut db);
        stage(&mut db, &record);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let expected = match fault {
            0 => {
                store
                    .db
                    .execute(
                        "UPDATE tab_rows SET icon='changed evidence' WHERE local_id='pin-a'",
                        [],
                    )
                    .unwrap();
                Error::InvalidData
            }
            1 => {
                store
                    .db
                    .execute("UPDATE data_settings SET scope_generation=5", [])
                    .unwrap();
                Error::RecoveryRequired
            }
            2 => {
                store
                    .db
                    .execute("UPDATE data_settings SET desired_pin_scope=1", [])
                    .unwrap();
                Error::UnsupportedState
            }
            _ => {
                store.fenced = true;
                Error::Fenced
            }
        };
        let before = f.scan().digest();
        let high = store.control.state().unwrap().high_water;
        assert_eq!(
            store.preview_pin_repair_arrivals(store.token(), case_id()),
            Err(expected)
        );
        assert_eq!(f.scan().digest(), before);
        assert_eq!(store.control.state().unwrap().high_water, high);
    }
}

#[test]
fn repeated_component_arrival_descriptors_produce_one_deterministic_merge() {
    let mut expected = None;
    for reversed in [false, true] {
        let f = fixture(0);
        let mut db = f.connection();
        let old = prepare(&mut db);
        let mut component = old.component().clone();
        let mut duplicate = component.pins[0].arrivals[0].clone();
        let (_, url, partner) = duplicate.signature.parts();
        duplicate.signature =
            a::Signature::new("e\u{301}".into(), url.into(), partner.map(str::to_owned));
        component.pins[0].arrivals.push(duplicate);
        if reversed {
            component.pins[0].arrivals.reverse();
        }
        let record = Record::new(
            old.store(),
            old.case(),
            old.view(),
            component,
            old.evidence().to_vec(),
        )
        .unwrap();
        stage(&mut db, &record);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let store = Store::open(&mut control, &f.path).unwrap();
        let preview = store
            .preview_pin_repair_arrivals(store.token(), case_id())
            .unwrap()
            .unwrap();
        assert_eq!(preview.arrivals.len(), 1);
        assert!(matches!(preview.arrivals[0].disposition, D::Merge { .. }));
        if let Some(expected) = &expected {
            assert_eq!(&preview.arrivals, expected);
        } else {
            expected = Some(preview.arrivals);
        }
    }
}
