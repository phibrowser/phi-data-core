use super::*;
use crate::{
    pin_evidence,
    pin_repairs::{self as repairs, Evidence, EvidenceKind, Record, RecordError},
};
use phi_core::{
    ids::{LocalTabId, ServerEntityId, ServerVersion},
    pin_identity::{Key, allocation as a, components as c},
};
use sha2::{Digest, Sha256};

#[path = "data_pin_allocation_evidence_tests.rs"]
mod allocations;
#[path = "data_pin_repair_gate_tests.rs"]
mod gates;

fn case_id() -> OperationId {
    OperationId::from_bytes([8; 16])
}
fn record(db: &mut Connection, incoming: bool) -> Record {
    let tx = db.transaction().unwrap();
    let image = pin_evidence::capture(
        &tx,
        StoreId::from_bytes([2; 16]),
        StoreRevision::new(0).unwrap(),
        &[LocalTabId::new("pin-a".into()).unwrap()],
    )
    .unwrap()
    .remove(0);
    let key = Key::new(
        "00000000-0000-0000-0000-000000000000".into(),
        wire::PinOwner::App,
    )
    .unwrap();
    let signature = a::Signature::new("é".into(), "https://pin.test/".into(), None);
    let candidate = a::Candidate {
        id: 1,
        row: image.row.clone(),
        source_row: image.row.clone(),
        source_revision: image.revision,
        source_identity: key.clone(),
        base: key.clone(),
        index: 0,
        signature: signature.clone(),
    };
    let mut arrivals = Vec::new();
    let mut evidence = vec![
        Evidence {
            kind: EvidenceKind::Cursor,
            key: b"old-association".to_vec(),
            bytes: b"exact-retained-cursor-evidence\0".to_vec(),
        },
        Evidence {
            kind: EvidenceKind::PreparedRequest,
            key: b"batch".to_vec(),
            bytes: b"public-request-unknown-outcome".to_vec(),
        },
    ];
    if incoming {
        let payload = wire::PhiEntity {
            kind: Some(wire::EntityKind::PinTab(wire::PinTabEntity {
                pin_uuid: key.lineage().into(),
                owner: key.owner().clone(),
                title: Some(wire::SettingValue::string("é", 80)),
                url: Some(wire::SettingValue::string("https://pin.test/", 70)),
                unknown: vec![0x78, 9],
                ..Default::default()
            })),
            unknown: vec![0xa0, 6, 1],
        }
        .encode();
        let arrival = a::Arrival {
            key: key.clone(),
            server_id: ServerEntityId::new("server:opaque\0id".into()).unwrap(),
            version: ServerVersion::new(7).unwrap(),
            payload_digest: Sha256::digest(&payload).into(),
            signature: signature.clone(),
        };
        let evidence_key = repairs::arrival_key(&arrival);
        evidence.push(Evidence {
            kind: EvidenceKind::IncomingPayload,
            key: evidence_key.clone(),
            bytes: payload,
        });
        evidence.push(Evidence {
            kind: EvidenceKind::IncomingEnvelope,
            key: evidence_key,
            bytes: vec![0, 255, 7, 0],
        });
        arrivals.push(arrival);
    }
    let proposals = a::plan(
        &a::Context {
            operation: OperationId::from_bytes([9; 16]),
            generation: Generation::new(4).unwrap(),
            evidence_digest: [3; 32],
        },
        &[candidate],
        &[],
        &arrivals,
    )
    .unwrap();
    let source = c::RowEvidence {
        row: image.row.clone(),
        revision: image.revision,
        identity: key,
        signature,
        partner: None,
        original: image.original,
        comparable: image.comparable,
    };
    let component = c::plan(
        &proposals,
        &[c::Binding {
            candidate: 1,
            sources: vec![image.row.clone()],
        }],
        &[source],
        &[c::ExternalReference {
            source: b"retained-reference".to_vec(),
            target: image.row,
            original: vec![0, 4, 0, 255],
        }],
    )
    .unwrap()
    .remove(0);
    Record::new(
        StoreId::from_bytes([2; 16]),
        case_id(),
        StoreRevision::new(0).unwrap(),
        component,
        evidence,
    )
    .unwrap()
}

#[test]
fn repair_record_retains_sources_bindings_allocations_payloads_unknowns_and_context() {
    let f = fixture(0);
    let mut db = f.connection();
    let record = record(&mut db, true);
    let bytes = record.encode();
    // Independent check of the fixed record header and digest domain.
    let mut header = b"phi-pin-repair-v1\0".to_vec();
    header.extend_from_slice(&10u32.to_be_bytes());
    header.extend_from_slice(&[2; 16]);
    header.extend_from_slice(&[8; 16]);
    header.extend_from_slice(&0i64.to_be_bytes());
    assert!(bytes.starts_with(&header));
    assert_eq!(record.digest(), <[u8; 32]>::from(Sha256::digest(&bytes)));
    assert_eq!(Record::decode(&bytes).unwrap(), record);
    for version in [7_u32, 8, 10] {
        let mut unsupported = bytes.clone();
        unsupported[17..21].copy_from_slice(&version.to_be_bytes());
        assert!(Record::decode(&unsupported).is_err());
    }
    let mut reversed = record.evidence().to_vec();
    reversed.reverse();
    assert_eq!(
        Record::new(
            record.store(),
            record.case(),
            record.view(),
            record.component().clone(),
            reversed
        )
        .unwrap()
        .encode(),
        bytes
    );
    for len in 0..bytes.len() {
        assert!(Record::decode(&bytes[..len]).is_err(), "prefix {len}");
    }
    for offset in [0, 17, header.len()] {
        let mut broken = bytes.clone();
        broken[offset] ^= 255;
        assert!(Record::decode(&broken).is_err());
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(Record::decode(&trailing).is_err());
}

#[test]
fn alias_repair_record_versions_exact_evidence_and_refuses_downgrade_or_unproved_alias() {
    let f = fixture(0);
    let mut db = f.connection();
    let original = record(&mut db, true);
    let mut component = original.component().clone();
    let mut evidence = original.evidence().to_vec();
    let arrival = &mut component.pins[0].arrivals[0];
    let old_key = repairs::arrival_key(arrival);
    let alias = Key::new(
        arrival.key.lineage().into(),
        wire::PinOwner::Profile("app".into()),
    )
    .unwrap();
    arrival.key = alias.clone();
    let new_key = repairs::arrival_key(arrival);
    for item in &mut evidence {
        if item.key != old_key {
            continue;
        }
        item.key = new_key.clone();
        if item.kind == EvidenceKind::IncomingPayload {
            let mut entity = wire::PhiEntity::decode(&item.bytes).unwrap();
            let Some(wire::EntityKind::PinTab(pin)) = &mut entity.kind else {
                panic!()
            };
            pin.owner = alias.owner().clone();
            item.bytes = entity.encode();
            arrival.payload_digest = Sha256::digest(&item.bytes).into();
        }
    }
    component
        .reasons
        .insert(c::Reason::Allocation(a::Reason::ClientTagAlias));
    let make = |c, e| Record::new(original.store(), original.case(), original.view(), c, e);
    let changed = make(component.clone(), evidence.clone()).unwrap();
    assert_eq!(changed.component().sources, original.component().sources);
    assert_eq!(changed.component().pins[0].arrivals[0].key, alias);
    assert!(changed.encode().starts_with(b"phi-pin-repair-v2\0"));
    assert_eq!(Record::decode(&changed.encode()).unwrap(), changed);
    // Owner-name aliasing reserves evidence but never proves a shared owner.
    assert!(
        changed
            .unclaimed_source(&changed.component().pins[0].arrivals[0])
            .is_none()
    );
    for (record, prefix) in [
        (&changed, b"phi-pin-repair-v1\0"),
        (&original, b"phi-pin-repair-v2\0"),
    ] {
        let mut wrong = record.encode();
        wrong[..prefix.len()].copy_from_slice(prefix);
        assert_eq!(Record::decode(&wrong), Err(RecordError::NonCanonical));
    }
    component
        .reasons
        .remove(&c::Reason::Allocation(a::Reason::ClientTagAlias));
    assert_eq!(
        make(component.clone(), evidence.clone()),
        Err(RecordError::InvalidPlan)
    );
    component
        .reasons
        .insert(c::Reason::Allocation(a::Reason::ClientTagAlias));
    component.pins[0].arrivals[0].key = Key::new("unrelated".into(), wire::PinOwner::App).unwrap();
    assert_eq!(make(component, evidence), Err(RecordError::InvalidPlan));
}

#[test]
fn repair_record_refuses_missing_binding_image_or_arrival_evidence_and_changed_allocations() {
    let f = fixture(0);
    let mut db = f.connection();
    let original = record(&mut db, true);
    for case in 0..8 {
        let mut component = original.component().clone();
        let mut evidence = original.evidence().to_vec();
        match case {
            0 => component.bindings.clear(),
            1 => component.sources[0].original.pop().map(|_| ()).unwrap(),
            2 => component.sources[0].comparable.push(0),
            3 => component.pins[0].allocation.ordinal = 1,
            4 => component.pins[0].allocation.rule_version = 99,
            5 => evidence.retain(|e| e.kind != EvidenceKind::IncomingPayload),
            6 => evidence.retain(|e| e.kind != EvidenceKind::IncomingEnvelope),
            7 => evidence
                .iter_mut()
                .find(|e| e.kind == EvidenceKind::IncomingPayload)
                .unwrap()
                .bytes
                .push(0),
            _ => unreachable!(),
        }
        assert!(
            Record::new(
                original.store(),
                original.case(),
                original.view(),
                component,
                evidence
            )
            .is_err(),
            "case {case}"
        );
    }
    let mut component = original.component().clone();
    component.reasons.clear();
    assert_eq!(
        Record::new(
            original.store(),
            original.case(),
            original.view(),
            component,
            original.evidence().to_vec()
        )
        .unwrap_err(),
        RecordError::InvalidPlan
    );
}

#[test]
fn repair_codec_retains_nonzero_derivation_and_every_half_of_a_real_split_component() {
    let f = fixture(0);
    let mut db = f.connection();
    let single = record(&mut db, false);
    let mut derived = single.component().clone();
    let allocation = &mut derived.pins[0].allocation;
    allocation.ordinal = 7;
    allocation.target = Key::new(
        phi_core::pin_identity::derived_lineage(allocation.base.lineage(), 7)
            .as_str()
            .into(),
        wire::PinOwner::App,
    )
    .unwrap();
    allocation.members[0].index = i64::MIN;
    let derived = Record::new(
        single.store(),
        single.case(),
        single.view(),
        derived,
        single.evidence().to_vec(),
    )
    .unwrap();
    assert_eq!(Record::decode(&derived.encode()).unwrap(), derived);

    let fields: Vec<_> = db
        .prepare("SELECT * FROM tab_rows LIMIT 0")
        .unwrap()
        .column_names()
        .iter()
        .map(|name| {
            match *name {
                "local_id" => "'pin-b'",
                "pin_lineage" => "CAST('second-lineage' AS BLOB)",
                "split_partner" => "'pin-a'",
                other => other,
            }
            .to_owned()
        })
        .collect();
    db.execute(
        &format!(
            "INSERT INTO tab_rows SELECT {} FROM tab_rows WHERE local_id='pin-a'",
            fields.join(",")
        ),
        [],
    )
    .unwrap();
    db.execute(
        "UPDATE tab_rows SET split_partner='pin-b' WHERE local_id='pin-a'",
        [],
    )
    .unwrap();
    let ids = vec![
        LocalTabId::new("pin-a".into()).unwrap(),
        LocalTabId::new("pin-b".into()).unwrap(),
    ];
    let keys = [
        single.component().sources[0].identity.clone(),
        Key::new("second-lineage".into(), wire::PinOwner::App).unwrap(),
    ];
    let tx = db.transaction().unwrap();
    let images = pin_evidence::capture(&tx, single.store(), single.view(), &ids).unwrap();
    tx.commit().unwrap();
    let mut candidates = Vec::new();
    let mut sources = Vec::new();
    let mut bindings = Vec::new();
    for (i, image) in images.into_iter().enumerate() {
        let signature = a::Signature::new(
            "é".into(),
            "https://pin.test/".into(),
            Some(keys[1 - i].lineage().into()),
        );
        candidates.push(a::Candidate {
            id: i as u64 + 1,
            row: image.row.clone(),
            source_row: image.row.clone(),
            source_revision: image.revision,
            source_identity: keys[i].clone(),
            base: keys[i].clone(),
            index: i as i64,
            signature: signature.clone(),
        });
        bindings.push(c::Binding {
            candidate: i as u64 + 1,
            sources: vec![image.row.clone()],
        });
        sources.push(c::RowEvidence {
            row: image.row,
            revision: image.revision,
            identity: keys[i].clone(),
            signature,
            partner: Some(ids[1 - i].clone()),
            original: image.original,
            comparable: image.comparable,
        });
    }
    let proposals = a::plan(single.context(), &candidates, &[], &[]).unwrap();
    let component = c::plan(
        &proposals,
        &bindings,
        &sources,
        &single.component().external,
    )
    .unwrap()
    .remove(0);
    assert_eq!(component.pins.len(), 2);
    assert!(component.pins.iter().all(|p| p.partner_candidate.is_some()));
    let paired = Record::new(
        single.store(),
        single.case(),
        single.view(),
        component,
        single.evidence().to_vec(),
    )
    .unwrap();
    assert_eq!(Record::decode(&paired.encode()).unwrap(), paired);
    let mut tx = db.transaction().unwrap();
    repairs::stage(&mut tx, &paired).unwrap();
    tx.commit().unwrap();
    drop(db);
    let mut db = f.connection();
    let tx = db.transaction().unwrap();
    assert_eq!(
        repairs::inspect(&tx, paired.case())
            .unwrap()
            .unwrap()
            .record,
        paired
    );
}

#[test]
fn repair_staging_is_atomic_idempotent_and_preserves_live_rows_assets_and_cursors_on_reopen() {
    let f = fixture(0);
    let mut db = f.connection();
    let record = record(&mut db, true);
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON")
        .unwrap();
    let originals = record.component().sources[0].original.clone();
    let cursor: Vec<u8> = db
        .query_row(
            "SELECT server_payload FROM entity_cursors WHERE kind=3",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let mut tx = db.transaction().unwrap();
    let result = repairs::stage(&mut tx, &record).unwrap();
    assert_eq!(
        (result.revision.get(), result.sequence.get(), result.replay),
        (1, 3, false)
    );
    assert!(repairs::inspect(&tx, case_id()).unwrap().is_some());
    // A released savepoint is not outer durability.
    tx.rollback().unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM pin_identity_repairs", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    let mut tx = db.transaction().unwrap();
    repairs::stage(&mut tx, &record).unwrap();
    tx.commit().unwrap();
    drop(db);
    let mut db = f.connection();
    let mut tx = db.transaction().unwrap();
    assert_eq!(
        repairs::inspect(&tx, case_id()).unwrap().unwrap().record,
        record
    );
    let replay = repairs::stage(&mut tx, &record).unwrap();
    assert!(replay.replay);
    assert_eq!(replay.sequence.get(), 3);
    assert_eq!(
        pin_evidence::capture(
            &tx,
            record.store(),
            StoreRevision::new(1).unwrap(),
            &[LocalTabId::new("pin-a".into()).unwrap()]
        )
        .unwrap()[0]
            .original,
        originals
    );
    assert_eq!(
        tx.query_row(
            "SELECT server_payload FROM entity_cursors WHERE kind=3",
            [],
            |r| r.get::<_, Vec<u8>>(0)
        )
        .unwrap(),
        cursor
    );
    let mut different = record.component().clone();
    different.reasons.insert(c::Reason::MissingPartner);
    let changed = Record::new(
        record.store(),
        record.case(),
        record.view(),
        different,
        record.evidence().to_vec(),
    )
    .unwrap();
    assert!(matches!(
        repairs::stage(&mut tx, &changed),
        Err(repairs::Error::CaseConflict)
    ));
    tx.commit().unwrap();
    let snapshot = f.scan();
    assert_eq!(
        (snapshot.view_revision(), snapshot.storage_commit_sequence()),
        (1, 3)
    );
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    assert!(matches!(
        Store::open(&mut control, &f.path),
        Err(Error::UnsupportedState)
    )); // Component admission is not yet implemented.
}

#[test]
fn repair_staging_refuses_stale_scope_revision_and_changed_source_without_touching_evidence() {
    for sql in [
        "UPDATE data_settings SET scope_generation=5",
        "UPDATE store_meta SET view_revision=1",
        "UPDATE tab_rows SET icon='changed' WHERE local_id='pin-a'",
    ] {
        let f = fixture(0);
        let mut db = f.connection();
        let record = record(&mut db, false);
        db.execute(sql, []).unwrap();
        let before = f.scan();
        let mut tx = db.transaction().unwrap();
        assert!(matches!(
            repairs::stage(&mut tx, &record),
            Err(repairs::Error::StaleEvidence)
        ));
        tx.commit().unwrap();
        assert_eq!(f.scan().digest(), before.digest());
    }
    let f = fixture(0);
    let mut db = f.connection();
    let original = record(&mut db, false);
    let wrong = Record::new(
        StoreId::from_bytes([7; 16]),
        original.case(),
        original.view(),
        original.component().clone(),
        original.evidence().to_vec(),
    )
    .unwrap();
    let mut tx = db.transaction().unwrap();
    assert!(matches!(
        repairs::stage(&mut tx, &wrong),
        Err(repairs::Error::WrongStore)
    ));
    tx.commit().unwrap();
}

#[test]
fn repair_inspection_refuses_tampered_record_digest_status_or_sequence_without_rewriting() {
    for sql in [
        "UPDATE pin_identity_repairs SET evidence_digest=zeroblob(32)",
        "UPDATE pin_identity_repairs SET status=99",
        "UPDATE pin_identity_repairs SET created_sequence=99",
        "UPDATE pin_identity_repairs SET case_record=x'00'",
    ] {
        let f = fixture(0);
        let mut db = f.connection();
        let record = record(&mut db, false);
        let mut tx = db.transaction().unwrap();
        repairs::stage(&mut tx, &record).unwrap();
        tx.commit().unwrap();
        db.execute(sql, []).unwrap();
        let before = f.scan();
        let tx = db.transaction().unwrap();
        assert!(repairs::inspect(&tx, case_id()).is_err());
        tx.commit().unwrap();
        assert_eq!(f.scan().digest(), before.digest());
    }
}

#[test]
fn repair_crash_child() {
    let Some(path) = std::env::var_os("PHI_REPAIR_CRASH_DATA") else {
        return;
    };
    let mut db = Connection::open(path).unwrap();
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON")
        .unwrap();
    let record = record(&mut db, true);
    let mut tx = db.transaction().unwrap();
    repairs::stage(&mut tx, &record).unwrap();
    if std::env::var("PHI_REPAIR_CRASH_PHASE").unwrap() == "committed" {
        tx.commit().unwrap();
        std::process::exit(72);
    }
    std::process::exit(71);
}

#[test]
fn repair_savepoint_rolls_back_insert_and_sequence_even_if_outer_transaction_commits() {
    for sqlite in [false, true] {
        let f = fixture(0);
        let mut db = f.connection();
        let record = record(&mut db, false);
        let mut tx = db.transaction().unwrap();
        tx.execute(
            "INSERT INTO allocator_state VALUES('unrelated-outer-write',9)",
            [],
        )
        .unwrap();
        assert!(matches!(
            repairs::stage_failure(&mut tx, &record, sqlite),
            Err(repairs::Error::Storage(_))
        ));
        tx.commit().unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM pin_identity_repairs", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            db.query_row(
                "SELECT view_revision,storage_commit_sequence FROM store_meta",
                [],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            )
            .unwrap(),
            (0, 2)
        );
        assert_eq!(
            db.query_row(
                "SELECT next_value FROM allocator_state WHERE name='unrelated-outer-write'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            9
        );
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM sqlite_temp_schema WHERE type='trigger'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        let mut tx = db.transaction().unwrap();
        assert!(!repairs::stage(&mut tx, &record).unwrap().replay);
        tx.commit().unwrap();
    }
}

#[test]
fn complete_repair_batches_share_one_commit_and_refuse_partial_replay() {
    fn batch(db: &mut Connection) -> Vec<Record> {
        let first = record(db, false);
        let mut component = first.component().clone();
        let target = Key::new(
            component.pins[0].allocation.base.lineage().into(),
            wire::PinOwner::Profile("target-profile".into()),
        )
        .unwrap();
        let allocation = &mut component.pins[0].allocation;
        allocation.candidate = 2;
        allocation.row = LocalTabId::new("new-scope-copy".into()).unwrap();
        allocation.base = target.clone();
        allocation.target = target.clone();
        allocation.members[0].id = 2;
        allocation.members[0].row = allocation.row.clone();
        allocation.members[0].base = target;
        component.bindings[0].candidate = 2;
        let second = Record::new(
            first.store(),
            OperationId::from_bytes([10; 16]),
            first.view(),
            component,
            first.evidence().to_vec(),
        )
        .unwrap();
        vec![first, second]
    }
    for failure in [Some(0), Some(1), None] {
        let f = fixture(0);
        let mut db = f.connection();
        let records = batch(&mut db);
        let mut tx = db.transaction().unwrap();
        if let Some(index) = failure {
            assert!(repairs::stage_batch_failure(&mut tx, &records, index).is_err());
        } else {
            let result = repairs::stage_batch(&mut tx, &records).unwrap();
            assert_eq!((result.revision.get(), result.sequence.get()), (1, 3));
        }
        tx.commit().unwrap();
        let mut tx = db.transaction().unwrap();
        for record in &records {
            assert_eq!(
                repairs::inspect(&tx, record.case()).unwrap().is_some(),
                failure.is_none()
            );
        }
        if failure.is_none() {
            let mut reversed = records.clone();
            reversed.reverse();
            assert!(repairs::stage_batch(&mut tx, &reversed).unwrap().replay);
        }
        tx.commit().unwrap();
    }
    let f = fixture(0);
    let mut db = f.connection();
    let records = batch(&mut db);
    let mut tx = db.transaction().unwrap();
    repairs::stage(&mut tx, &records[0]).unwrap();
    tx.commit().unwrap();
    let before = f.scan();
    let mut tx = db.transaction().unwrap();
    assert!(matches!(
        repairs::stage_batch(&mut tx, &records),
        Err(repairs::Error::CaseConflict)
    ));
    tx.commit().unwrap();
    assert_eq!(f.scan().digest(), before.digest());
}

#[test]
fn repair_records_survive_lost_ack_but_not_process_exit_before_outer_commit() {
    for phase in ["uncommitted", "committed"] {
        let f = fixture(0);
        let mut db = f.connection();
        let record = record(&mut db, true);
        let before = f.scan();
        drop(db);
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("data::tests::pins::repairs::repair_crash_child")
            .arg("--nocapture")
            .env("PHI_REPAIR_CRASH_DATA", &f.path)
            .env("PHI_REPAIR_CRASH_PHASE", phase)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(if phase == "committed" { 72 } else { 71 }),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut db = f.connection();
        let mut tx = db.transaction().unwrap();
        let stored = repairs::inspect(&tx, case_id()).unwrap();
        if phase == "committed" {
            assert_eq!(stored.unwrap().record, record);
            assert!(repairs::stage(&mut tx, &record).unwrap().replay);
        } else {
            assert!(stored.is_none());
        }
        tx.commit().unwrap();
        if phase == "uncommitted" {
            assert_eq!(f.scan().digest(), before.digest());
        }
    }
}
