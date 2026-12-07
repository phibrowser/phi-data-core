use phi_core::{
    ids::{BatchId, OperationId, StoreId},
    keys::{self, SymmetricKey},
    projection::Kind,
    sync::prepared::{Artifact, Context, EntityKey, Snapshot},
    wire::*,
};

fn context() -> Context {
    Context {
        store: StoreId::from_bytes([1; 16]),
        batch: BatchId::from_bytes([2; 16]),
        request: OperationId::from_bytes([3; 16]),
        parent: None,
        security_generation: 4,
        enrollment_epoch: 5,
    }
}
fn key() -> SymmetricKey {
    SymmetricKey::from_bytes(&[6; 32]).unwrap()
}

#[test]
fn splitting_keeps_exact_ciphertexts_and_all_sent_evidence_in_original_order() {
    let mut entries: Vec<_> = [
        Kind::Profile,
        Kind::Space,
        Kind::Bookmark,
        Kind::Pin,
        Kind::Rule,
    ]
    .into_iter()
    .map(sample)
    .collect();
    let parent = entries[0].key.clone();
    for entry in &mut entries[1..] {
        entry.dependencies.push(parent.clone());
    }
    let original = Artifact::prepare(context(), entries, "birthday", "device", &key()).unwrap();
    let mut next = context();
    next.batch = BatchId::from_bytes([44; 16]);
    next.request = OperationId::from_bytes([45; 16]);
    let child = original.subset(next, 1..4).unwrap();
    assert_eq!(child.record().entries, original.record().entries[1..4]);
    assert_eq!(
        child.request().entries(),
        &original.request().entries()[1..4]
    );
    assert_eq!(child.request().birthday(), original.request().birthday());
    assert_eq!(
        child.request().cache_guid(),
        original.request().cache_guid()
    );
    child.verify_key(&key()).unwrap();
    let mut detached = child.record().clone();
    detached.context.parent = None;
    assert!(Artifact::restore(detached).is_err());
    let restored = Artifact::restore(child.into_record()).unwrap();
    assert_eq!(restored.record().entries, original.record().entries[1..4]);
    for range in [0..0, 0..5, 4..6] {
        assert!(original.subset(next, range).is_err());
    }
    assert!(original.subset(context(), 0..1).is_err());
    next.enrollment_epoch += 1;
    assert!(original.subset(next, 0..1).is_err());
}
fn sample(kind: Kind) -> Snapshot {
    let value = SettingValue::string("retained edit", 17);
    let projection = PhiEntity {
        kind: Some(match kind {
            Kind::Settings => EntityKind::Setting(SettingEntity {
                values: [("future-key".into(), value)].into(),
                ..Default::default()
            }),
            Kind::Space => EntityKind::Space(SpaceEntity {
                space_uuid: "opaque SPACE".into(),
                name: Some(value),
                ..Default::default()
            }),
            Kind::Bookmark => EntityKind::Bookmark(BookmarkEntity {
                bookmark_uuid: "bookmark".into(),
                title: Some(value),
                ..Default::default()
            }),
            Kind::Pin => EntityKind::PinTab(PinTabEntity {
                pin_uuid: "pin".into(),
                owner: PinOwner::Profile("legacy-owner".into()),
                title: Some(value),
                ..Default::default()
            }),
            Kind::Rule => EntityKind::UrlRule(UrlRuleEntity {
                rule_uuid: "rule".into(),
                host: Some(value),
                ..Default::default()
            }),
            Kind::Profile => EntityKind::Profile(ProfileEntity {
                profile_uuid: "opaque PROFILE".into(),
                name: Some(value),
                ..Default::default()
            }),
        }),
        unknown: vec![0x98, 6, 0x81, 0],
    }
    .encode();
    Snapshot {
        key: EntityKey::from_payload(&projection).unwrap(),
        local_claim: Some("physical-local-row".into()),
        projection: Some(projection),
        local_revision: 19,
        base_server_id: None,
        base_server_version: 0,
        scope_generation: (kind == Kind::Pin).then_some(23),
        deleted: false,
        dependencies: vec![],
    }
}
fn prepare(snapshot: Snapshot) -> Artifact {
    Artifact::prepare(
        context(),
        vec![snapshot],
        "birthday",
        "registered-device",
        &key(),
    )
    .unwrap()
}
fn varint(mut value: usize) -> Vec<u8> {
    let mut out = vec![];
    while value >= 128 {
        out.push(value as u8 | 128);
        value >>= 7;
    }
    out.push(value as u8);
    out
}
fn ciphertext(specifics: &[u8]) -> Vec<u8> {
    let raw = [
        varint((21 << 3) | 2),
        varint(specifics.len()),
        specifics.to_vec(),
    ]
    .concat();
    updates::decode_entity(&raw).unwrap().ciphertext
}

#[test]
fn all_kinds_restore_exact_encryption_and_sent_projection_without_key_or_entropy() {
    for number in 1..=6 {
        let snapshot = sample(Kind::from_number(number).unwrap());
        let artifact = prepare(snapshot.clone());
        let record = artifact.into_record();
        let decrypted = keys::open_symmetric(
            &ciphertext(record.entries[0].specifics.as_deref().unwrap()),
            &key(),
        )
        .unwrap();
        assert_eq!(decrypted.expose(), snapshot.projection.as_deref().unwrap());
        let restored = Artifact::restore(record.clone()).unwrap();
        restored.verify_key(&key()).unwrap();
        assert!(
            restored
                .verify_key(&SymmetricKey::from_bytes(&[99; 32]).unwrap())
                .is_err()
        );
        assert_eq!(restored.record(), &record);
        assert_eq!(restored.request().body(), record.exact_request);
        assert_eq!(restored.record().entries[0].snapshot, snapshot);
    }
}

#[test]
fn ciphertext_nonce_cursor_and_local_revision_cannot_reset_rejected_semantic_intent() {
    let first = prepare(sample(Kind::Bookmark));
    let mut next = sample(Kind::Bookmark);
    next.local_revision += 1;
    next.base_server_id = Some("server".into());
    next.base_server_version = 8;
    let second = prepare(next.clone());
    assert_ne!(first.request().body(), second.request().body());
    assert_ne!(
        first.record().request_digest,
        second.record().request_digest
    );
    assert_eq!(
        first.record().entries[0].intent_digest,
        second.record().entries[0].intent_digest
    );
    let mut entity = PhiEntity::decode(next.projection.as_ref().unwrap()).unwrap();
    let Some(EntityKind::Bookmark(bookmark)) = &mut entity.kind else {
        panic!()
    };
    bookmark.title = Some(SettingValue::string("new deliberate edit", 24));
    next.projection = Some(entity.encode());
    let edited = prepare(next);
    assert_ne!(
        first.record().entries[0].intent_digest,
        edited.record().entries[0].intent_digest
    );
    assert_eq!(
        PhiEntity::decode(
            first.record().entries[0]
                .snapshot
                .projection
                .as_ref()
                .unwrap()
        )
        .unwrap()
        .unknown,
        vec![0x98, 6, 0x81, 0]
    );
}

#[test]
fn retained_metadata_corruption_or_cross_account_rebinding_never_restores() {
    let original = prepare(sample(Kind::Pin)).into_record();
    for change in 0..20 {
        let mut changed = original.clone();
        let entry = &mut changed.entries[0];
        match change {
            0 => changed.context.store = StoreId::from_bytes([33; 16]),
            1 => changed.context.batch = BatchId::from_bytes([33; 16]),
            2 => changed.context.request = OperationId::from_bytes([33; 16]),
            3 => changed.context.security_generation += 1,
            4 => changed.context.enrollment_epoch += 1,
            5 => changed.exact_request.push(0),
            6 => changed.request_digest[0] ^= 1,
            7 => entry.snapshot.local_claim = None,
            8 => entry.snapshot.local_revision += 1,
            9 => entry.snapshot.scope_generation = Some(24),
            10 => entry.snapshot.projection.as_mut().unwrap().push(0),
            11 => entry.snapshot.base_server_id = Some("forged".into()),
            12 => entry.snapshot.base_server_version = 8,
            13 => entry.snapshot.deleted = true,
            14 => entry.snapshot.key.kind = Kind::Bookmark,
            15 => entry.snapshot.key.identity.push(0),
            16 => entry.comparison.push(0),
            17 => entry.intent_digest[0] ^= 1,
            18 => entry.specifics.as_mut().unwrap().push(0),
            19 => entry.snapshot.dependencies.push(sample(Kind::Profile).key),
            _ => unreachable!(),
        }
        assert!(Artifact::restore(changed).is_err(), "mutation {change}");
    }
}

#[test]
fn tombstones_retain_original_id_version_and_absence_of_specifics_for_every_kind() {
    for number in 1..=6 {
        let mut snapshot = sample(Kind::from_number(number).unwrap());
        snapshot.deleted = true;
        snapshot.projection = None;
        snapshot.base_server_id = Some("original-id".into());
        snapshot.base_server_version = 27;
        let artifact = prepare(snapshot);
        let restored = Artifact::restore(artifact.into_record()).unwrap();
        let entry = &restored.request().entries()[0];
        assert!(entry.deleted);
        assert!(entry.specifics.is_none());
        assert_eq!(entry.server_id.as_deref(), Some("original-id"));
        assert_eq!(entry.base_version, 27);
        assert!(restored.record().entries[0].comparison.is_empty());
    }
}

#[test]
fn invalid_identity_scope_presence_and_dependency_aliases_do_not_prepare() {
    for change in 0..10 {
        let mut snapshot = sample(Kind::Bookmark);
        match change {
            0 => snapshot.key.identity = b"another-id".to_vec(),
            1 => snapshot.key.kind = Kind::Rule,
            2 => snapshot.projection = None,
            3 => snapshot.deleted = true,
            4 => snapshot.scope_generation = Some(0),
            5 => snapshot.base_server_version = 1,
            6 => snapshot.local_revision = -1,
            7 => snapshot.dependencies.push(snapshot.key.clone()),
            8 => snapshot.dependencies = vec![sample(Kind::Profile).key; 2],
            9 => snapshot.local_claim = Some(String::new()),
            _ => unreachable!(),
        }
        assert!(
            Artifact::prepare(context(), vec![snapshot], "birthday", "device", &key()).is_err(),
            "mutation {change}"
        );
    }
    // Distinct internal tuples can alias the native wire identity. No batch may
    // use the hash as proof that both local claims can be sent independently.
    let first = sample(Kind::Pin);
    let mut second = first.clone();
    let mut entity = PhiEntity::decode(second.projection.as_ref().unwrap()).unwrap();
    let Some(EntityKind::PinTab(pin)) = &mut entity.kind else {
        panic!()
    };
    pin.owner = PinOwner::Space("legacy-owner".into());
    second.projection = Some(entity.encode());
    second.key = EntityKey::from_payload(second.projection.as_ref().unwrap()).unwrap();
    assert_ne!(first.key, second.key);
    assert_eq!(first.key.tag(), second.key.tag());
    assert!(
        Artifact::prepare(context(), vec![first, second], "birthday", "device", &key()).is_err()
    );
}

#[test]
fn twenty_five_entries_are_bounded_and_dependencies_survive_restore() {
    let mut snapshots = Vec::new();
    for i in 0..25 {
        let mut snapshot = sample(Kind::Bookmark);
        let mut entity = PhiEntity::decode(snapshot.projection.as_ref().unwrap()).unwrap();
        let Some(EntityKind::Bookmark(bookmark)) = &mut entity.kind else {
            panic!()
        };
        bookmark.bookmark_uuid = format!("bookmark-{i}");
        snapshot.projection = Some(entity.encode());
        snapshot.key = EntityKey::from_payload(snapshot.projection.as_ref().unwrap()).unwrap();
        snapshot.dependencies = vec![sample(Kind::Profile).key, sample(Kind::Space).key];
        snapshots.push(snapshot);
    }
    let artifact =
        Artifact::prepare(context(), snapshots.clone(), "birthday", "device", &key()).unwrap();
    let record = artifact.into_record();
    let restored = Artifact::restore(record).unwrap();
    assert_eq!(restored.record().entries.len(), 25);
    assert_eq!(
        restored.record().entries[0].snapshot.dependencies[0].kind,
        Kind::Space
    );
    assert_eq!(
        restored.record().entries[0].snapshot.dependencies[1].kind,
        Kind::Profile
    );
    snapshots.push(sample(Kind::Rule));
    assert!(Artifact::prepare(context(), snapshots, "birthday", "device", &key()).is_err());
}
