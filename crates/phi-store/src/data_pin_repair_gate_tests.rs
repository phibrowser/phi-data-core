use super::*;
#[path = "data_pin_application_tests.rs"]
mod application;
#[path = "data_pin_arrival_tests.rs"]
mod arrivals;
#[path = "data_pin_decision_tests.rs"]
mod decisions;
use phi_core::bookmarks::{
    creation::CreateFolder,
    editing::Patch,
    movement::{Destination, Parent},
};

fn id(value: &str) -> LocalTabId {
    LocalTabId::new(value.into()).unwrap()
}
fn supported(db: &mut Connection) -> Record {
    let old = record(db, true);
    let mut component = old.component().clone();
    component.external.clear();
    component.reasons.remove(&c::Reason::ExternalReference);
    let mut evidence: Vec<_> = old
        .evidence()
        .iter()
        .filter(|e| {
            matches!(
                e.kind,
                EvidenceKind::IncomingPayload | EvidenceKind::IncomingEnvelope
            )
        })
        .cloned()
        .collect();
    let payload = evidence
        .iter_mut()
        .find(|e| e.kind == EvidenceKind::IncomingPayload)
        .unwrap();
    let mut entity = wire::PhiEntity::decode(&payload.bytes).unwrap();
    let Some(wire::EntityKind::PinTab(pin)) = &mut entity.kind else {
        panic!()
    };
    pin.title.as_mut().unwrap().updated_at_ms = 5000;
    payload.bytes = entity.encode();
    component.pins[0].arrivals[0].payload_digest = Sha256::digest(&payload.bytes).into();
    Record::new(old.store(), old.case(), old.view(), component, evidence).unwrap()
}
fn stage(db: &mut Connection, record: &Record) {
    let mut tx = db.transaction().unwrap();
    repairs::stage(&mut tx, record).unwrap();
    tx.commit().unwrap();
}
fn expect_repair(store: &mut Store<'_, '_>, request: &Request) -> Outcome {
    let revision = StoreRevision::new(header(&store.db).unwrap().0).unwrap();
    let clock = store.control.state().unwrap().high_water;
    let result = store.execute_at(store.token(), request, date()).unwrap();
    assert_eq!(
        result,
        Outcome::Rejected {
            revision,
            reason: Rejection::PinIdentityRepairRequired(case_id()),
        }
    );
    assert_eq!(store.control.state().unwrap().high_water, clock);
    result
}
fn add_other_pin(db: &Connection, linked: bool) {
    db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,revision,split_partner) SELECT 'pin-b',3,1,'other','https://other.test/',1,created_at,updated_at,0,'',0,0,0,CAST('other-lineage' AS BLOB),0,0,'',0,? FROM tab_rows WHERE local_id='pin-a'", [linked.then_some("pin-a")]).unwrap();
}
fn other_edit(operation: u8) -> Request {
    let mut c = edit(0, operation, Some("other changed"), None);
    let Command::EditPin(p) = &mut c.command else {
        panic!()
    };
    p.id = id("pin-b");
    c
}
fn folder(operation: u8) -> Request {
    let mut c = request(operation, "unused");
    c.expected_revision = None;
    c.command = Command::CreateFolder(CreateFolder {
        title: "new folder".into(),
        destination: Destination {
            owner: phi_core::bookmarks::movement::Owner {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                space: SpaceRef::Default,
            },
            parent: Parent::UseRoot,
        },
        index: Some(0),
    });
    c
}
fn with_target(old: &Record, row: LocalTabId, key: Key) -> Record {
    let mut component = old.component().clone();
    let pin = &mut component.pins[0];
    pin.allocation.row = row.clone();
    pin.allocation.base = key.clone();
    pin.allocation.target = key.clone();
    pin.allocation.members[0].row = row;
    pin.allocation.members[0].base = key;
    pin.arrivals.clear();
    component.reasons = [c::Reason::Allocation(a::Reason::OccupiedIdentity)].into();
    Record::new(old.store(), old.case(), old.view(), component, vec![]).unwrap()
}

#[test]
fn compatible_bookmark_moves_respect_filtered_ids_and_indirect_root_reservations() {
    // Keeps the settle pass off: it witnesses the command gates of an open case (M4).
    crate::data::tests::keep_pin_repair_cases();
    use phi_core::bookmarks::selection::{Gesture, Request as SelectionRequest};
    for indirect in [false, true] {
        let f = fixture(0);
        let mut db = f.connection();
        let reserved = id(if indirect { "root" } else { "future-target" });
        let old = supported(&mut db);
        let record = with_target(
            &old,
            reserved.clone(),
            old.component().pins[0].allocation.base.clone(),
        );
        stage(&mut db, &record);
        let mut command = folder(123);
        command.command = Command::MoveBookmarkSelection(SelectionRequest {
            gesture: Gesture::SpaceBatch,
            selection: if indirect {
                vec![id("a")]
            } else {
                vec![id("a"), reserved]
            },
            source_profile: LocalProfileId::new("Default".into()).unwrap(),
            source_space: Some(SpaceRef::Default),
            destination: Destination {
                owner: phi_core::bookmarks::movement::Owner {
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    space: SpaceRef::Default,
                },
                parent: Parent::UseRoot,
            },
            index: Some(0),
        });
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if indirect {
            let plan = plan_geometry(&store.db, &command)
                .unwrap()
                .unwrap()
                .unwrap();
            let Mutation::MoveSelection(plan) = plan.mutation else {
                panic!()
            };
            assert!(
                plan.changes
                    .iter()
                    .any(|c| c.id.as_str() == "root" && c.raw_updated)
            );
        }
        expect_repair(&mut store, &command);
        assert_eq!(
            store
                .inspect_pin_repair(store.token(), record.case())
                .unwrap()
                .unwrap()
                .record,
            record
        );
    }
}

#[test]
fn space_rebind_respects_future_pin_owner_reservations_without_touching_the_case() {
    let f = fixture(0);
    let mut db = f.connection();
    db.execute(
        "INSERT INTO profiles VALUES('Other','other-guid','Other',NULL,NULL,0,0,0)",
        [],
    )
    .unwrap();
    db.execute(
        "INSERT INTO space_mappings VALUES(1,'work',CAST('work-global' AS BLOB),0,1)",
        [],
    )
    .unwrap();
    let old = supported(&mut db);
    let record = with_target(
        &old,
        id("future-space-pin"),
        Key::new(
            "future-lineage".into(),
            wire::PinOwner::Space("work-global".into()),
        )
        .unwrap(),
    );
    stage(&mut db, &record);
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let mut c = edit(0, 110, None, None);
    c.command = Command::RebindSpace(phi_core::commands::RebindSpace {
        id: LocalSpaceId::new("work".into()).unwrap(),
        profile: LocalProfileId::new("Other".into()).unwrap(),
    });
    let result = expect_repair(&mut store, &c);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT profile_id FROM spaces WHERE local_id='work'",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "Default"
    );
    assert_eq!(
        store
            .inspect_pin_repair(store.token(), case_id())
            .unwrap()
            .unwrap()
            .record,
        record
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(store.execute_at(store.token(), &c, date()).unwrap(), result);
}

#[test]
fn profile_pin_cascade_repair_staging_cannot_acquire_a_reserved_destination() {
    for availability in [1, 2] {
        let f = fixture(0);
        let mut db = f.connection();
        db.execute(
            "INSERT INTO profiles VALUES('Ordinary','ordinary-guid',NULL,NULL,NULL,?,0,0)",
            [availability],
        )
        .unwrap();
        db.execute(
            "INSERT INTO profile_mappings VALUES('Ordinary',CAST('ordinary' AS BLOB),0,0)",
            [],
        )
        .unwrap();
        let old = supported(&mut db);
        let record = with_target(
            &old,
            id("future-target"),
            Key::new(
                "future-lineage".into(),
                wire::PinOwner::Profile("ordinary".into()),
            )
            .unwrap(),
        );
        let before = f.scan().digest();
        let mut tx = db.transaction().unwrap();
        assert!(matches!(
            repairs::stage(&mut tx, &record),
            Err(repairs::Error::StaleEvidence)
        ));
        tx.commit().unwrap();
        assert_eq!(f.scan().digest(), before);
        db.execute(
            "UPDATE profiles SET availability=0 WHERE local_id='Ordinary'",
            [],
        )
        .unwrap();
        stage(&mut db, &record);
    }
}

#[test]
fn profile_pin_cascade_repair_staging_cannot_acquire_an_unavailable_source() {
    let f = fixture(1);
    let mut db = f.connection();
    // The staging layer preserves evidence, before the runtime mapper admits it.
    let record = record(&mut db, false);
    db.execute(
        "UPDATE profiles SET availability=1 WHERE local_id='Default'",
        [],
    )
    .unwrap();
    let before = f.scan().digest();
    let mut tx = db.transaction().unwrap();
    assert!(matches!(
        repairs::stage(&mut tx, &record),
        Err(repairs::Error::StaleEvidence)
    ));
    tx.commit().unwrap();
    assert_eq!(f.scan().digest(), before);
}

#[test]
fn protected_commands_have_durable_typed_receipts_while_unrelated_edits_continue() {
    let f = fixture(0);
    let mut db = f.connection();
    add_other_pin(&db, false);
    let record = supported(&mut db);
    stage(&mut db, &record);
    let original = record.component().sources[0].original.clone();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(store.control.state().unwrap().high_water, 5000);
    let token = store.token();
    assert_eq!(
        store
            .inspect_pin_repair(token, case_id())
            .unwrap()
            .unwrap()
            .record,
        record
    );
    assert!(
        store
            .inspect_pin_repair(token, OperationId::from_bytes([99; 16]))
            .unwrap()
            .is_none()
    );
    let mut commands = vec![
        edit(0, 101, Some("protected change"), None),
        edit(0, 102, None, None),
    ];
    let mut c = edit(0, 103, None, None);
    c.command = Command::DeletePin(phi_core::pins::Delete {
        only_this_pane: false,
        id: id("pin-a"),
        owner: owner(0),
        scope_generation: Generation::new(4).unwrap(),
    });
    commands.push(c);
    let mut c = edit(0, 104, None, None);
    c.command = Command::SetPinSplit(phi_core::pins::SetPinSplit {
        panes: Vec::new(),
        id: id("pin-b"),
        owner: owner(0),
        scope_generation: Generation::new(4).unwrap(),
        partner: Some(id("pin-a")),
        layout: Patch::Keep,
    });
    commands.push(c);
    let mut c = edit(0, 105, None, None);
    c.command = Command::TransferPin(phi_core::pins::TransferRequest {
        scope_generation: Generation::new(4).unwrap(),
        transfer: phi_core::pins::Transfer {
            id: id("pin-a"),
            source: owner(0),
            target: owner(0),
            partner_hint: None,
            index: 1,
            index_includes_source: false,
        },
    });
    commands.push(c);
    let expected: Vec<_> = commands
        .iter()
        .map(|c| expect_repair(&mut store, c))
        .collect();
    assert_eq!(header(&store.db).unwrap(), (1, 8));
    let mut unrelated = request(106, "bookmark edited");
    unrelated.expected_revision = None;
    assert_eq!(
        store.execute_at(token, &unrelated, date()).unwrap(),
        Outcome::Changed(StoreRevision::new(2).unwrap())
    );
    assert_eq!(store.control.state().unwrap().high_water, 5001);
    assert_eq!(
        store.execute_at(token, &other_edit(107), date()).unwrap(),
        Outcome::Changed(StoreRevision::new(3).unwrap())
    );
    let captured = pin_evidence::capture_in_view(
        &store.db,
        record.store(),
        StoreRevision::new(3).unwrap(),
        &[id("pin-a")],
    )
    .unwrap();
    assert_eq!(captured[0].original, original);
    let before_retry = f.scan().digest();
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(matches!(
        store.inspect_pin_repair(token, case_id()),
        Err(Error::StaleSession)
    ));
    assert_eq!(
        store
            .inspect_pin_repair(store.token(), case_id())
            .unwrap()
            .unwrap()
            .record,
        record
    );
    for (request, outcome) in commands.iter().zip(expected) {
        assert_eq!(
            store.execute_at(store.token(), request, date()).unwrap(),
            outcome
        );
    }
    let mut changed = commands[0].clone();
    let Command::EditPin(p) = &mut changed.command else {
        panic!()
    };
    p.title = Some("different intent".into());
    assert_eq!(
        store.execute_at(store.token(), &changed, date()),
        Err(Error::OperationIdConflict)
    );
    assert_eq!(f.scan().digest(), before_retry);
}

/// Schema 11, wider splits: membership in a split of three or four panes joins
/// a member to its anchor in the repair gates exactly as a partner link joins a
/// pair, so a member outside the case cannot be edited while the case holds
/// another member; an unrelated solo still can.
#[test]
fn wide_split_membership_cannot_bypass_a_case() {
    let f = fixture(0);
    let mut db = f.connection();
    add_other_pin(&db, false);
    db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,revision) SELECT ?1,3,1,'third','https://third.test/',?2,created_at,updated_at,0,'',0,0,0,CAST(?1 AS BLOB),0,0,'',0 FROM tab_rows WHERE local_id='pin-a'", params!["pin-c", 2]).unwrap();
    db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,revision) SELECT ?1,3,1,'solo','https://solo.test/',?2,created_at,updated_at,0,'',0,0,0,CAST(?1 AS BLOB),0,0,'',0 FROM tab_rows WHERE local_id='pin-a'", params!["pin-d", 3]).unwrap();
    db.execute_batch("BEGIN; UPDATE tab_rows SET split_anchor='pin-a',split_slot=CASE local_id WHEN 'pin-a' THEN 0 WHEN 'pin-b' THEN 1 ELSE 2 END WHERE local_id IN ('pin-a','pin-b','pin-c'); COMMIT").unwrap();
    let record = supported(&mut db);
    stage(&mut db, &record);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    for (operation, member) in [(120, "pin-b"), (121, "pin-c")] {
        let mut request = other_edit(operation);
        let Command::EditPin(p) = &mut request.command else {
            panic!()
        };
        p.id = id(member);
        expect_repair(&mut store, &request);
    }
    // Slice 3: a split naming a member through its pane list, and the
    // deletion of one pane, are gated as their whole units.
    for (operation, command) in [
        (
            123,
            Command::SetPinSplit(phi_core::pins::SetPinSplit {
                id: id("pin-d"),
                owner: phi_core::pins::Owner::App,
                scope_generation: phi_core::ids::Generation::new(4).unwrap(),
                partner: None,
                layout: phi_core::bookmarks::editing::Patch::Keep,
                panes: vec![id("pin-d"), id("pin-c"), id("pin-b")],
            }),
        ),
        (
            124,
            Command::DeletePin(phi_core::pins::Delete {
                id: id("pin-c"),
                owner: phi_core::pins::Owner::App,
                scope_generation: phi_core::ids::Generation::new(4).unwrap(),
                only_this_pane: true,
            }),
        ),
    ] {
        let mut request = other_edit(operation);
        request.command = command;
        expect_repair(&mut store, &request);
    }
    let mut solo = other_edit(122);
    let Command::EditPin(p) = &mut solo.command else {
        panic!()
    };
    p.id = id("pin-d");
    assert!(matches!(
        store.execute_at(store.token(), &solo, date()).unwrap(),
        Outcome::Changed(_)
    ));
}

#[test]
fn indirect_pin_reordering_and_inbound_split_links_cannot_bypass_a_case() {
    for linked in [false, true] {
        let f = fixture(0);
        let mut db = f.connection();
        add_other_pin(&db, linked);
        db.execute("UPDATE tab_rows SET local_index=CASE local_id WHEN 'pin-a' THEN 1 ELSE 0 END WHERE row_kind=3", []).unwrap();
        let record = supported(&mut db);
        stage(&mut db, &record);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if linked {
            expect_repair(&mut store, &other_edit(110));
        }
        let mut deletion = other_edit(111);
        deletion.command = Command::DeletePin(phi_core::pins::Delete {
            only_this_pane: false,
            id: id("pin-b"),
            owner: owner(0),
            scope_generation: Generation::new(4).unwrap(),
        });
        expect_repair(&mut store, &deletion);
        expect_repair(&mut store, &create(0, 112, true));
        let mut movement = other_edit(113);
        movement.command = Command::TransferPin(phi_core::pins::TransferRequest {
            scope_generation: Generation::new(4).unwrap(),
            transfer: phi_core::pins::Transfer {
                id: id("pin-b"),
                source: owner(0),
                target: owner(0),
                partner_hint: None,
                index: 2,
                index_includes_source: true,
            },
        });
        expect_repair(&mut store, &movement);
        let captured = pin_evidence::capture_in_view(
            &store.db,
            record.store(),
            StoreRevision::new(1).unwrap(),
            &[id("pin-a")],
        )
        .unwrap();
        assert_eq!(captured[0].original, record.component().sources[0].original);
    }
}

#[test]
fn pending_target_rows_reserve_other_families_and_their_indirect_write_footprints() {
    // Keeps the settle pass off: it witnesses the command gates of an open case (M4).
    crate::data::tests::keep_pin_repair_cases();
    for existing in [false, true] {
        let f = fixture(0);
        let mut db = f.connection();
        let command = folder(114);
        let row = if existing {
            id("a")
        } else {
            phi_core::ids::generate_local_tab_id(command.store, command.operation, 0)
        };
        let old = supported(&mut db);
        let record = with_target(&old, row, old.component().pins[0].allocation.base.clone());
        stage(&mut db, &record);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        expect_repair(&mut store, &command);
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM tab_rows WHERE row_kind<>3", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            2
        );
        assert_eq!(header(&store.db).unwrap().0, 1);
    }
}

#[test]
fn pending_target_identity_blocks_creation_without_changing_existing_projection() {
    // Keeps the settle pass off: it witnesses the command gates of an open case (M4).
    crate::data::tests::keep_pin_repair_cases();
    let f = fixture(0);
    let mut db = f.connection();
    db.execute(
        "UPDATE tab_rows SET rank=? WHERE local_id='pin-a'",
        [crate::values::RankValue(
            phi_core::rank::StoredRank::new("a".into(), 0).unwrap(),
        )],
    )
    .unwrap();
    let mut command = create(0, 115, false);
    let Command::CreatePins(c) = &mut command.command else {
        panic!()
    };
    c.index = None;
    let lineage = phi_core::ids::generate_pin_lineage(command.store, command.operation, 0);
    let old = supported(&mut db);
    let record = with_target(
        &old,
        id("reserved-physical"),
        Key::new(lineage.as_str().into(), wire::PinOwner::App).unwrap(),
    );
    stage(&mut db, &record);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let planned = plan_geometry(&store.db, &command)
        .unwrap()
        .unwrap()
        .unwrap();
    let Mutation::CreatePins(plan) = planned.mutation else {
        panic!()
    };
    assert!(!plan.placements.iter().any(|p| p.id.as_str() == "pin-a"));
    // This would otherwise allocate the already reserved identity, regardless
    // of the distinct physical target row retained by the repair plan.
    expect_repair(&mut store, &command);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap(),
        1
    );
    let mut unrelated = command.clone();
    unrelated.operation = OperationId::from_bytes([117; 16]);
    assert!(matches!(
        store.execute_at(store.token(), &unrelated, date()).unwrap(),
        Outcome::Created { .. }
    ));
    let current = pin_evidence::capture_in_view(
        &store.db,
        record.store(),
        StoreRevision::new(2).unwrap(),
        &[id("pin-a")],
    )
    .unwrap();
    assert_eq!(current[0].original, record.component().sources[0].original);
}

#[test]
fn client_tag_and_normalized_lineage_aliases_protect_other_live_rows() {
    // Keeps the settle pass off: it witnesses the command gates of an open case (M4).
    crate::data::tests::keep_pin_repair_cases();
    for alias in 0..5 {
        let f = fixture(0);
        let mut db = f.connection();
        add_other_pin(&db, false);
        let key = match alias {
            0 => Key::new("other-lineage".into(), wire::PinOwner::App).unwrap(),
            1 => Key::new(
                "other-lineage".into(),
                wire::PinOwner::Profile("app".into()),
            )
            .unwrap(),
            2 | 3 => {
                db.execute("UPDATE tab_rows SET pin_lineage=CAST('Other-ǅ' AS BLOB) WHERE local_id='pin-b'", []).unwrap();
                Key::new(
                    "other-ǅ".into(),
                    if alias == 2 {
                        wire::PinOwner::App
                    } else {
                        wire::PinOwner::Profile("app".into())
                    },
                )
                .unwrap()
            }
            _ => {
                db.execute(
                    "UPDATE tab_rows SET pin_lineage=? WHERE local_id='pin-b'",
                    ["e\u{301}".as_bytes()],
                )
                .unwrap();
                Key::new("é".into(), wire::PinOwner::App).unwrap()
            }
        };
        let original = supported(&mut db);
        let record = with_target(&original, id("different-physical-target"), key);
        stage(&mut db, &record);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        expect_repair(&mut store, &other_edit(118));
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT title FROM tab_rows WHERE local_id='pin-b'",
                    [],
                    |r| r.get::<_, String>(0)
                )
                .unwrap(),
            "other"
        );
    }
}

#[test]
fn overlapping_cases_choose_stable_case_independent_of_insert_order() {
    for reverse in [false, true] {
        let f = fixture(0);
        let mut db = f.connection();
        let first = supported(&mut db);
        let mut component = first.component().clone();
        component.pins[0].allocation.candidate = 2;
        component.pins[0].allocation.members[0].id = 2;
        component.bindings[0].candidate = 2;
        let second = Record::new(
            first.store(),
            OperationId::from_bytes([10; 16]),
            first.view(),
            component,
            first.evidence().to_vec(),
        )
        .unwrap();
        let mut records = vec![first, second];
        if reverse {
            records.reverse();
        }
        let mut tx = db.transaction().unwrap();
        repairs::stage_batch(&mut tx, &records).unwrap();
        tx.commit().unwrap();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        expect_repair(&mut store, &edit(0, 119, None, None));
        assert!(
            store
                .inspect_pin_repair(store.token(), OperationId::from_bytes([10; 16]))
                .unwrap()
                .is_some()
        );
    }
}

#[test]
fn cross_owner_transfer_respects_reserved_target_key_and_physical_id() {
    // Keeps the settle pass off: it witnesses the command gates of an open case (M4).
    crate::data::tests::keep_pin_repair_cases();
    for physical in [false, true] {
        let f = fixture(1);
        let mut db = f.connection();
        db.execute_batch("INSERT INTO profiles VALUES('Other','other',NULL,NULL,NULL,0,0,0),('Target','target',NULL,NULL,NULL,0,0,0);
            INSERT INTO profile_mappings VALUES('Default',CAST('default-owner' AS BLOB),0,0),('Other',CAST('other-owner' AS BLOB),0,0),('Target',CAST('target-owner' AS BLOB),0,0);
            INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,revision)
            SELECT 'pin-b',3,1,'other','https://other.test/',0,created_at,updated_at,0,'',0,0,0,'Other',CAST('other-lineage' AS BLOB),0,1,'Other',0 FROM tab_rows WHERE local_id='pin-a';").unwrap();
        let mut command = edit(1, 120, None, None);
        command.command = Command::TransferPin(phi_core::pins::TransferRequest {
            scope_generation: Generation::new(4).unwrap(),
            transfer: phi_core::pins::Transfer {
                id: id("pin-b"),
                source: Owner::Profile(LocalProfileId::new("Other".into()).unwrap()),
                target: Owner::Profile(LocalProfileId::new("Target".into()).unwrap()),
                partner_hint: None,
                index: 0,
                index_includes_source: false,
            },
        });
        let old = supported(&mut db);
        let row = if physical {
            phi_core::ids::generate_local_tab_id(command.store, command.operation, 0)
        } else {
            id("future-target")
        };
        let target = Key::new(
            if physical {
                "different-lineage"
            } else {
                "other-lineage"
            }
            .into(),
            wire::PinOwner::Profile("target-owner".into()),
        )
        .unwrap();
        let old = with_target(&old, row, target);
        let source = Key::new(
            "00000000-0000-0000-0000-000000000000".into(),
            wire::PinOwner::Profile("default-owner".into()),
        )
        .unwrap();
        let mut component = old.component().clone();
        component.sources[0].identity = source.clone();
        component.pins[0].allocation.source_identity = source.clone();
        component.pins[0].allocation.members[0].source_identity = source;
        let record = Record::new(old.store(), old.case(), old.view(), component, vec![]).unwrap();
        stage(&mut db, &record);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let planned = plan_geometry(&store.db, &command)
            .unwrap()
            .unwrap()
            .unwrap();
        let Mutation::TransferPin(plan) = planned.mutation else {
            panic!()
        };
        assert!(!plan.repair_rows().contains(&id("pin-a")));
        expect_repair(&mut store, &command);
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT profile_id FROM tab_rows WHERE local_id='pin-b'",
                    [],
                    |r| r.get::<_, String>(0)
                )
                .unwrap(),
            "Other"
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap(),
            2
        );
    }
}

#[test]
fn each_opaque_context_kind_and_external_reference_keeps_the_writer_fenced() {
    for kind in [
        None,
        Some(EvidenceKind::Cursor),
        Some(EvidenceKind::PreparedRequest),
        Some(EvidenceKind::Reservation),
        Some(EvidenceKind::Page),
    ] {
        let f = fixture(0);
        let mut db = f.connection();
        let old = supported(&mut db);
        let mut component = old.component().clone();
        let mut evidence = old.evidence().to_vec();
        if let Some(kind) = kind {
            evidence.push(Evidence {
                kind,
                key: b"opaque".to_vec(),
                bytes: b"preserved public context".to_vec(),
            });
        } else {
            component.external.push(c::ExternalReference {
                source: b"unknown origin".to_vec(),
                target: id("pin-a"),
                original: vec![1, 2],
            });
            component.reasons.insert(c::Reason::ExternalReference);
        }
        let record = Record::new(old.store(), old.case(), old.view(), component, evidence).unwrap();
        stage(&mut db, &record);
        let before = f.scan().digest();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let state = control.state().unwrap();
        assert!(
            matches!(
                Store::open(&mut control, &f.path),
                Err(Error::UnsupportedState)
            ),
            "{kind:?}"
        );
        assert_eq!(control.state().unwrap(), state);
        assert_eq!(f.scan().digest(), before);
    }
    // Removing opaque bytes does not turn an unresolved context dependency into
    // a closed local component. Its reason alone must retain the mount fence.
    for reason in [
        c::Reason::ExternalReference,
        c::Reason::Allocation(a::Reason::UncertainRequest),
        c::Reason::Allocation(a::Reason::OtherReservation),
        c::Reason::Allocation(a::Reason::ChangedEvidence),
    ] {
        let f = fixture(0);
        let mut db = f.connection();
        let old = supported(&mut db);
        let mut component = old.component().clone();
        component.reasons.insert(reason);
        let record = Record::new(
            old.store(),
            old.case(),
            old.view(),
            component,
            old.evidence().to_vec(),
        )
        .unwrap();
        stage(&mut db, &record);
        let before = f.scan().digest();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let state = control.state().unwrap();
        assert!(
            matches!(
                Store::open(&mut control, &f.path),
                Err(Error::UnsupportedState)
            ),
            "{reason:?}"
        );
        assert_eq!(control.state().unwrap(), state);
        assert_eq!(f.scan().digest(), before);
    }
}

#[test]
fn unsupported_or_changed_repair_context_refuses_mount_without_checkpoint_writes() {
    for fault in 0..7 {
        let f = fixture(0);
        let mut db = f.connection();
        let record = if fault == 0 {
            record(&mut db, true)
        } else {
            supported(&mut db)
        };
        stage(&mut db, &record);
        match fault {
            0 => {}
            1 => {
                db.execute(
                    "UPDATE tab_rows SET override_title='changed evidence' WHERE local_id='pin-a'",
                    [],
                )
                .unwrap();
            }
            2 => {
                db.execute("UPDATE data_settings SET scope_generation=5", [])
                    .unwrap();
            }
            3 => {
                db.execute("UPDATE pin_identity_repairs SET status=1", [])
                    .unwrap();
            }
            4 => {
                db.execute(
                    "UPDATE pin_identity_repairs SET evidence_digest=zeroblob(32)",
                    [],
                )
                .unwrap();
            }
            5 => {
                db.execute("UPDATE tab_assets SET bytes=x'0123'", [])
                    .unwrap();
            }
            6 => {
                db.execute("DELETE FROM tab_assets", []).unwrap();
            }
            _ => unreachable!(),
        }
        let before = f.scan().digest();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let state = control.state().unwrap();
        let checkpoint = control.checkpoint().unwrap();
        assert!(
            matches!(
                Store::open(&mut control, &f.path),
                Err(Error::InvalidData | Error::UnsupportedState)
            ),
            "fault {fault}"
        );
        assert_eq!(control.state().unwrap(), state);
        assert_eq!(control.checkpoint().unwrap(), checkpoint);
        assert_eq!(f.scan().digest(), before);
    }
}

#[test]
fn rejected_receipt_failures_rollback_and_lost_ack_replays_without_clock_reservation() {
    for failure in [
        Some(Failure::Sequence),
        Some(Failure::Receipt),
        Some(Failure::Commit),
        None,
    ] {
        let f = fixture(0);
        let mut db = f.connection();
        let record = supported(&mut db);
        stage(&mut db, &record);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        store.failure = failure;
        if failure.is_none() {
            store.db.pragma_update(None, "query_only", true).unwrap();
        }
        let before = f.scan().digest();
        let command = edit(0, 116, Some("protected"), None);
        assert!(matches!(
            store.execute_at(store.token(), &command, date()),
            Err(Error::Storage(_) | Error::CommitOutcomeUnknown)
        ));
        assert_eq!(store.control.state().unwrap().high_water, 5000);
        if failure != Some(Failure::Commit) {
            assert_eq!(f.scan().digest(), before);
        }
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        expect_repair(&mut store, &command);
        assert_eq!(header(&store.db).unwrap(), (1, 4));
        assert_eq!(
            store
                .inspect_pin_repair(store.token(), case_id())
                .unwrap()
                .unwrap()
                .record,
            record
        );
    }
}

#[test]
fn a_protected_pin_refuses_its_last_seen_while_others_are_marked() {
    use crate::data::last_seen::Seen;
    let f = fixture(0);
    let mut db = f.connection();
    add_other_pin(&db, false);
    let record = supported(&mut db);
    stage(&mut db, &record);
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let token = store.token();
    let (view, sequence) = header(&store.db).unwrap();
    assert_eq!(
        store.mark_seen(token, &id("pin-a"), 9_000).unwrap(),
        Seen::Refused(
            StoreRevision::new(view).unwrap(),
            Rejection::PinIdentityRepairRequired(case_id())
        )
    );
    assert_eq!(header(&store.db).unwrap(), (view, sequence));
    assert!(matches!(
        store.mark_seen(token, &id("pin-b"), 9_000).unwrap(),
        Seen::Marked { pin: true, .. }
    ));
}

#[test]
fn a_protected_pin_refuses_its_image_while_another_write_of_the_batch_commits() {
    use crate::data::images::{ImageOutcome, ImageWrite};
    use phi_core::bookmarks::creation::LocalAsset;
    let f = fixture(0);
    let mut db = f.connection();
    add_other_pin(&db, false);
    let record = supported(&mut db);
    stage(&mut db, &record);
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let token = store.token();
    let (view, sequence) = header(&store.db).unwrap();
    let write = |row: &str| ImageWrite {
        row: id(row),
        pane: 0,
        image: Some(LocalAsset::Encoded(vec![7])),
        only_if_missing: false,
        expected_url: None,
    };
    let written = store
        .set_row_images_at(token, &[write("pin-a"), write("pin-b")], date())
        .unwrap();
    assert_eq!(
        written.outcomes,
        [
            ImageOutcome::Refused(Rejection::PinIdentityRepairRequired(case_id())),
            ImageOutcome::Changed
        ]
    );
    assert_eq!(header(&store.db).unwrap(), (view + 1, sequence + 1));
    assert!(written.pins && !written.bookmarks);
}
