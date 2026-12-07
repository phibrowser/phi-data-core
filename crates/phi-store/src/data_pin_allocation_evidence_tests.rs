//! Allocation evidence must never be interchangeable with a pending repair.
use super::*;
use crate::pin_allocations::Record as AllocationRecord;
#[path = "data_pin_allocation_journal_tests.rs"]
mod journal;

fn allocation(db: &mut Connection, matched: bool) -> (c::Component, Vec<Evidence>) {
    let original = record(db, matched);
    let mut component = original.component().clone();
    component.external.clear();
    component.reasons.clear();
    let pin = &mut component.pins[0];
    let a = &mut pin.allocation;
    a.ordinal = 1;
    a.row = LocalTabId::new("scope-copy".into()).unwrap();
    a.members[0].row = a.row.clone();
    a.target = Key::new(
        phi_core::pin_identity::derived_lineage(a.base.lineage(), 1)
            .as_str()
            .into(),
        a.base.owner().clone(),
    )
    .unwrap();
    let mut evidence = Vec::new();
    if matched {
        let arrival = &mut pin.arrivals[0];
        arrival.key = a.target.clone();
        let mut payload = wire::PhiEntity::decode(
            &original
                .evidence()
                .iter()
                .find(|e| e.kind == EvidenceKind::IncomingPayload)
                .unwrap()
                .bytes,
        )
        .unwrap();
        let Some(wire::EntityKind::PinTab(p)) = &mut payload.kind else {
            unreachable!()
        };
        p.pin_uuid = a.target.lineage().into();
        p.rank = Some(wire::SettingValue::string("V", 907));
        let payload = payload.encode();
        arrival.payload_digest = Sha256::digest(&payload).into();
        let key = repairs::arrival_key(arrival);
        evidence.push(Evidence {
            kind: EvidenceKind::IncomingPayload,
            key: key.clone(),
            bytes: payload,
        });
        evidence.push(Evidence {
            kind: EvidenceKind::IncomingEnvelope,
            key,
            bytes: vec![0, 255, 7, 0],
        });
        pin.match_arrival = Some(arrival.clone());
    }
    (component, evidence)
}

fn make(component: c::Component, evidence: Vec<Evidence>) -> Result<AllocationRecord, RecordError> {
    AllocationRecord::new(
        StoreId::from_bytes([2; 16]),
        OperationId::from_bytes([23; 16]),
        StoreRevision::new(0).unwrap(),
        component,
        evidence,
    )
}

#[test]
fn allocation_evidence_retains_exact_sources_and_match_bytes_without_becoming_a_repair() {
    for matched in [false, true] {
        let f = fixture(0);
        let mut db = f.connection();
        let before = f.scan();
        let (component, evidence) = allocation(&mut db, matched);
        let saved = make(component.clone(), evidence.clone()).unwrap();
        let bytes = saved.encode();
        let mut prefix = b"phi-pin-allocation-v1\0".to_vec();
        prefix.extend_from_slice(&10u32.to_be_bytes());
        prefix.extend_from_slice(&[2; 16]);
        prefix.extend_from_slice(&[23; 16]);
        prefix.extend_from_slice(&0i64.to_be_bytes());
        assert!(bytes.starts_with(&prefix));
        assert_eq!(AllocationRecord::decode(&bytes).unwrap(), saved);
        assert_eq!(saved.digest(), <[u8; 32]>::from(Sha256::digest(&bytes)));
        assert_eq!(saved.component().sources, component.sources);
        assert_eq!(saved.context(), &component.pins[0].allocation.context);
        assert_eq!(saved.high_water().unwrap(), if matched { 907 } else { 80 });
        assert_eq!(f.scan(), before, "encoding does not commit an allocation");
        assert!(Record::decode(&bytes).is_err());
        let mut relabelled = b"phi-pin-repair-v1\0".to_vec();
        relabelled.extend_from_slice(&bytes[b"phi-pin-allocation-v1\0".len()..]);
        assert!(Record::decode(&relabelled).is_err());
        let repair = record(&mut db, false).encode();
        let mut relabelled = b"phi-pin-allocation-v1\0".to_vec();
        relabelled.extend_from_slice(&repair[b"phi-pin-repair-v1\0".len()..]);
        assert!(AllocationRecord::decode(&relabelled).is_err());
        assert!(Record::new(saved.store(), saved.id(), saved.view(), component, evidence).is_err());
        assert!(repairs::pending_in_view(&db).unwrap().is_empty());
        for end in 0..bytes.len() {
            assert!(AllocationRecord::decode(&bytes[..end]).is_err(), "{end}");
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(AllocationRecord::decode(&trailing).is_err());
        // The previous row-image version (9) and a future one are refused.
        for version in [9u32, 11] {
            let mut bad_schema = bytes.clone();
            let offset = b"phi-pin-allocation-v1\0".len();
            bad_schema[offset..offset + 4].copy_from_slice(&version.to_be_bytes());
            assert!(AllocationRecord::decode(&bad_schema).is_err(), "{version}");
        }
    }
}

#[test]
fn allocation_evidence_rechecks_losslessness_instead_of_trusting_an_empty_reason_set() {
    let f = fixture(0);
    let mut db = f.connection();
    let (component, evidence) = allocation(&mut db, true);
    make(component.clone(), evidence.clone()).unwrap();
    let mut changed = component.clone();
    changed.pins[0].final_signature =
        a::Signature::new("different".into(), "https://pin.test/".into(), None);
    assert!(
        make(changed, evidence.clone()).is_err(),
        "a forged final signature must be refused"
    );
    let mut changed = component.clone();
    changed.pins[0].partner_candidate = Some(changed.pins[0].allocation.candidate);
    assert!(make(changed, evidence.clone()).is_err());
    let mut changed = component.clone();
    changed.pins[0].match_arrival.as_mut().unwrap().server_id =
        ServerEntityId::new("other-server".into()).unwrap();
    assert!(make(changed, evidence.clone()).is_err());
    let mut changed = component.clone();
    changed.pins[0].match_arrival = None;
    assert!(make(changed, evidence.clone()).is_err());
    let mut changed = evidence.clone();
    changed.push(Evidence {
        kind: EvidenceKind::PreparedRequest,
        key: b"unknown-request".to_vec(),
        bytes: vec![1],
    });
    assert!(make(component.clone(), changed).is_err());
    let mut changed = component;
    changed.reasons.insert(c::Reason::MissingPartner);
    assert!(make(changed, evidence).is_err());
}

#[test]
fn allocation_evidence_cannot_enter_the_pending_repair_journal() {
    let f = fixture(0);
    let mut db = f.connection();
    let (component, evidence) = allocation(&mut db, false);
    let internal = Record::allocation_evidence(
        StoreId::from_bytes([2; 16]),
        OperationId::from_bytes([23; 16]),
        StoreRevision::new(0).unwrap(),
        component,
        evidence,
    )
    .unwrap();
    let mut tx = db.transaction().unwrap();
    assert!(matches!(
        repairs::stage(&mut tx, &internal),
        Err(repairs::Error::Record(RecordError::InvalidPlan))
    ));
    assert!(repairs::pending_in_view(&tx).unwrap().is_empty());
}

#[test]
fn allocation_evidence_revalidates_the_whole_split_pair_after_derived_partner_mapping() {
    let f = fixture(0);
    let mut db = f.connection();
    db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,revision,split_partner) SELECT 'pin-b',3,1,title,url,1,created_at,updated_at,0,'',0,0,0,CAST('partner' AS BLOB),0,0,'',0,'pin-a' FROM tab_rows WHERE local_id='pin-a'", []).unwrap();
    db.execute(
        "UPDATE tab_rows SET split_partner='pin-b' WHERE local_id='pin-a'",
        [],
    )
    .unwrap();
    db.execute(
        "INSERT INTO tab_assets VALUES('pin-b',1,0,x'0100ff',NULL,NULL)",
        [],
    )
    .unwrap();
    let tx = db.transaction().unwrap();
    let images = pin_evidence::capture(
        &tx,
        StoreId::from_bytes([2; 16]),
        StoreRevision::new(0).unwrap(),
        &[
            LocalTabId::new("pin-a".into()).unwrap(),
            LocalTabId::new("pin-b".into()).unwrap(),
        ],
    )
    .unwrap();
    let bases: Vec<_> = ["00000000-0000-0000-0000-000000000000", "partner"]
        .iter()
        .map(|s| Key::new((*s).into(), wire::PinOwner::App).unwrap())
        .collect();
    let targets: Vec<_> = bases
        .iter()
        .map(|b| {
            Key::new(
                phi_core::pin_identity::derived_lineage(b.lineage(), 1)
                    .as_str()
                    .into(),
                wire::PinOwner::App,
            )
            .unwrap()
        })
        .collect();
    let context = a::Context {
        operation: OperationId::from_bytes([29; 16]),
        generation: Generation::new(4).unwrap(),
        evidence_digest: [8; 32],
    };
    let mut proposals = Vec::new();
    let mut sources = Vec::new();
    let mut bindings = Vec::new();
    let mut evidence = Vec::new();
    for i in 0..2 {
        let image = &images[i];
        let candidate = a::Candidate {
            id: i as u64,
            row: LocalTabId::new(format!("new-{i}")).unwrap(),
            source_row: image.row.clone(),
            source_revision: image.revision,
            source_identity: bases[i].clone(),
            base: bases[i].clone(),
            index: i as i64,
            signature: a::Signature::new(
                "é".into(),
                "https://pin.test/".into(),
                Some(bases[1 - i].lineage().into()),
            ),
        };
        sources.push(c::RowEvidence {
            row: image.row.clone(),
            revision: image.revision,
            identity: bases[i].clone(),
            signature: candidate.signature.clone(),
            partner: Some(images[1 - i].row.clone()),
            original: image.original.clone(),
            comparable: image.comparable.clone(),
        });
        bindings.push(c::Binding {
            candidate: i as u64,
            sources: vec![image.row.clone()],
        });
        let payload = wire::PhiEntity {
            kind: Some(wire::EntityKind::PinTab(wire::PinTabEntity {
                pin_uuid: targets[i].lineage().into(),
                owner: wire::PinOwner::App,
                title: Some(wire::SettingValue::string("é", 900 + i as i64)),
                url: Some(wire::SettingValue::string("https://pin.test/", 800)),
                rank: Some(wire::SettingValue::string("V", 700)),
                split_partner_uuid: Some(wire::SettingValue::string(targets[1 - i].lineage(), 950)),
                unknown: vec![0x78, 9],
                ..Default::default()
            })),
            unknown: vec![0xa0, 6, 1],
        }
        .encode();
        let arrival = a::Arrival {
            key: targets[i].clone(),
            server_id: ServerEntityId::new(format!("remote-{i}")).unwrap(),
            version: ServerVersion::new(3).unwrap(),
            payload_digest: Sha256::digest(&payload).into(),
            signature: candidate
                .signature
                .with_partner(Some(targets[1 - i].lineage())),
        };
        let key = repairs::arrival_key(&arrival);
        evidence.push(Evidence {
            kind: EvidenceKind::IncomingPayload,
            key: key.clone(),
            bytes: payload,
        });
        evidence.push(Evidence {
            kind: EvidenceKind::IncomingEnvelope,
            key,
            bytes: vec![i as u8, 255],
        });
        proposals.push(a::Proposal {
            allocation: a::Allocation {
                context: context.clone(),
                candidate: candidate.id,
                row: candidate.row.clone(),
                source_row: candidate.source_row.clone(),
                source_revision: candidate.source_revision,
                source_identity: candidate.source_identity.clone(),
                base: candidate.base.clone(),
                target: targets[i].clone(),
                ordinal: 1,
                rule_version: a::RULE_VERSION,
                members: vec![candidate],
            },
            arrivals: vec![arrival],
            disposition: a::Disposition::Unclaimed,
        });
    }
    let component = c::plan(&proposals, &bindings, &sources, &[])
        .unwrap()
        .remove(0);
    assert!(component.reasons.is_empty());
    let saved = make(component.clone(), evidence.clone()).unwrap();
    assert_eq!(AllocationRecord::decode(&saved.encode()).unwrap(), saved);
    assert_eq!(saved.high_water().unwrap(), 950);
    assert!(
        saved
            .component()
            .pins
            .iter()
            .all(|p| p.match_arrival.is_some())
    );
    let mut missing = component.clone();
    missing.pins.pop();
    assert!(make(missing, evidence.clone()).is_err());
    let mut stale = component;
    stale.pins[0].final_signature = stale.pins[0].allocation.members[0].signature.clone();
    assert!(
        make(stale, evidence).is_err(),
        "pre-derivation partner bytes cannot certify a final match"
    );
}

#[test]
fn allocation_evidence_cannot_turn_an_existing_cursor_into_a_new_claim() {
    let f = super::super::cursors::established(0, false);
    let mut db = f.connection();
    db.execute(
        "UPDATE entity_cursors SET server_provenance=3,reconciled_provenance=3",
        [],
    )
    .unwrap();
    db.execute(
        "INSERT INTO sync_state VALUES(1,NULL,'allocation-test',0,0,NULL,0,0,0,0,0,NULL,1)",
        [],
    )
    .unwrap();
    let previous = record(&mut db, false);
    let mut component = previous.component().clone();
    component.reasons.clear();
    component.external.clear();
    let key = Key::new("legacy-ǅ".into(), wire::PinOwner::App).unwrap();
    component.sources[0].identity = key.clone();
    let a = &mut component.pins[0].allocation;
    a.source_identity = key.clone();
    a.base = key.clone();
    a.target = key.clone();
    a.members[0].base = key.clone();
    a.members[0].source_identity = key.clone();
    let cursor = repairs::cursor::capture(&db, &key).unwrap().unwrap();
    let saved = make(component.clone(), vec![cursor.clone()]).unwrap();
    assert_eq!(saved.high_water().unwrap(), 900);
    assert_eq!(AllocationRecord::decode(&saved.encode()).unwrap(), saved);
    let original: Vec<u8> = db
        .query_row(
            "SELECT server_payload FROM entity_cursors WHERE kind=4",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let mut waiting = wire::PhiEntity::decode(&original).unwrap();
    let Some(wire::EntityKind::PinTab(pin)) = &mut waiting.kind else {
        unreachable!()
    };
    pin.split_partner_uuid = Some(wire::SettingValue::string("missing-peer", 1001));
    let waiting = waiting.encode();
    db.execute("UPDATE entity_cursors SET server_payload=?1,reconciled_payload=?1,pending_partner_lineage=CAST('missing-peer' AS BLOB)",[waiting]).unwrap();
    let waiting = repairs::cursor::capture(&db, &key).unwrap().unwrap();
    assert!(
        make(component.clone(), vec![waiting]).is_err(),
        "a retained logical wait cannot disappear from allocation evidence"
    );
    let a = &mut component.pins[0].allocation;
    a.row = LocalTabId::new("stolen-claim".into()).unwrap();
    a.members[0].row = a.row.clone();
    assert!(make(component, vec![cursor]).is_err());
}
