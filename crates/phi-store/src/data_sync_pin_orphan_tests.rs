//! Actual dead-Space page dispositions, distinct from missing mappings or rows.
use super::*;
use crate::data::space_deletion::{Decision, Observation, Outcome as HideOutcome};
use phi_core::{ids::SpaceUuid, sync::prepared::EntityKey};

pub(super) fn owned(id: &str, owner: PinOwner) -> Vec<u8> {
    let mut e = PhiEntity::decode(&pin(id, "", "V", 100)).unwrap();
    let Some(EntityKind::PinTab(p)) = &mut e.kind else {
        panic!()
    };
    p.owner = owner;
    e.encode()
}
pub(super) fn space() -> Vec<u8> {
    let mut e = PhiEntity::decode(&bookmark_tests::space()).unwrap();
    let Some(EntityKind::Space(s)) = &mut e.kind else {
        panic!()
    };
    s.space_uuid = "dying-space".into();
    s.profile_uuid = Some(SettingValue::string("account-default", 10));
    e.encode()
}
pub(super) fn space_scope(store: &mut Store<'_, '_>) {
    app_scope(store);
    store
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE data_settings SET actual_pin_scope=2,desired_pin_scope=2",
                [],
            )?;
            Ok(())
        })
        .unwrap()
}
pub(super) fn hide(store: &mut Store<'_, '_>, h: &sync::Handle, private: &DevicePrivateKey) {
    let key = EntityKey::from_payload(&space()).unwrap();
    finish(
        store,
        h,
        private,
        &page(
            b"dead-space",
            false,
            &[entity(&key.tag().unwrap(), 2, true, &[])],
        ),
    )
    .unwrap();
    let r = store
        .begin_sync_space_hide(
            store.token(),
            h,
            OperationId::from_bytes([231; 16]),
            SpaceUuid::new("dying-space".into()).unwrap(),
            0,
        )
        .unwrap();
    let observed = Observation::Present {
        local: r.local().clone(),
        importing: false,
    };
    let Decision::Dispatch(a) = store
        .finish_sync_space_hide_review(r, observed, 0, 1000)
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_sync_space_hide(a, HideOutcome::Hidden, 0, 1000)
        .unwrap();
}
fn dead(store: &mut Store<'_, '_>, private: &DevicePrivateKey, proof: &DeviceAuthorization) {
    let h = begin(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(b"space", true, &[arrival(1, &space())]),
    )
    .unwrap();
    hide(store, &h, private)
}
fn terminal(db: &Connection, payload: &[u8], version: i64) {
    let key = EntityKey::from_payload(payload).unwrap();
    assert!(db.query_row("SELECT server_version=? AND deleted_at_ms IS NOT NULL AND local_claim IS NULL AND server_payload IS NULL AND reconciled_payload IS NULL AND pending_delete=0 AND pending_outbound IS NULL FROM entity_cursors WHERE kind=4 AND identity=?",params![version,key.identity],|r|r.get::<_,bool>(0)).unwrap());
    assert!(
        !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE row_kind=3)",
            [],
            |r| r.get::<_, bool>(0)
        )
        .unwrap()
    );
}
#[test]
fn dead_space_pin_arrivals_finish_without_recreation_and_preserve_exact_versions() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, mut proof) = paired(&mut store);
    space_scope(&mut store);
    dead(&mut store, &private, &proof);
    let raw = owned("orphan", PinOwner::Space("dying-space".into()));
    let key = EntityKey::from_payload(&raw).unwrap();
    let first = arrival(1, &raw);
    for version in [1, 1, 2] {
        let entry = if version == 1 {
            first.clone()
        } else {
            arrival(version, &raw)
        };
        land(&mut store, &private, &proof, b"discard", &[entry]);
        terminal(&store.db, &raw, version as i64);
        drop(store);
        store = Store::open(&mut control, &f.path).unwrap();
        proof = fresh(&mut store, &private);
    }
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=27",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    land(&mut store, &private, &proof, b"empty", &[]);
    terminal(&store.db, &raw, 2);
    land(
        &mut store,
        &private,
        &proof,
        b"actual-death",
        &[entity(&key.tag().unwrap(), 3, true, &[])],
    );
    terminal(&store.db, &raw, 3);
    land(
        &mut store,
        &private,
        &proof,
        b"later-live",
        &[arrival(4, &raw)],
    );
    terminal(&store.db, &raw, 4);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn dead_space_pin_discard_distinguishes_owner_kind_mapping_loss_and_scope_gate() {
    for case in 0..5 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        space_scope(&mut store);
        dead(&mut store, &private, &proof);
        let owner = match case {
            0 => PinOwner::Space("unmapped-space".into()),
            1 => PinOwner::Profile("dying-space".into()),
            _ => PinOwner::Space("dying-space".into()),
        };
        let pending = match case {
            2 => Some(request_scope(&mut store, phi_core::pins::Scope::App)),
            3 => Some(request_scope(&mut store, phi_core::pins::Scope::Profile)),
            _ => None,
        };
        if case == 4 {
            app_scope(&mut store)
        }
        let raw = owned("owner-gate", owner);
        let key = EntityKey::from_payload(&raw).unwrap();
        let h = begin(&mut store, &private, &proof);
        let result = finish(
            &mut store,
            &h,
            &private,
            &page(b"owner-gate", false, &[arrival(1, &raw)]),
        );
        assert!(result.is_ok(), "case {case}: {result:?}");
        let count: i64 = store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=27",
                [],
                |r| r.get(0),
            )
            .unwrap();
        if case == 4 {
            terminal(&store.db, &raw, 1);
            assert_eq!(count, 1)
        } else {
            assert_eq!(count, 0);
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT disposition FROM unreadable_arrivals WHERE tag_hash=?",
                        [key.tag().unwrap()],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                0
            )
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if let Some(pending) = pending {
            // A valid pending choice parks the arrival without discarding it
            // or rolling back the complete page. Cancellation releases the gate.
            assert_eq!(
                store
                    .inspect_pin_scope(store.token())
                    .unwrap()
                    .unwrap()
                    .pending,
                Some(pending.clone())
            );
            cancel_scope(&mut store, &pending);
            let proof = fresh(&mut store, &private);
            land(&mut store, &private, &proof, b"scope-cancelled", &[]);
            terminal(&store.db, &raw, 1);
            drop(store);
            Store::open(&mut control, &f.path).unwrap();
        }
    }
}
#[test]
fn dead_space_does_not_discard_a_still_claimed_pin() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    space_scope(&mut store);
    let raw = owned("retained", PinOwner::Space("dying-space".into()));
    let key = EntityKey::from_payload(&raw).unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"live", true, &[arrival(1, &space()), arrival(1, &raw)]),
    )
    .unwrap();
    let original:(String,Vec<u8>,i64)=store.db.query_row("SELECT local_claim,server_payload,server_version FROM entity_cursors WHERE kind=4 AND identity=?",[&key.identity],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    hide(&mut store, &h, &private);
    land(&mut store, &private, &proof, b"held", &[arrival(2, &raw)]);
    assert_eq!(store.db.query_row("SELECT local_claim,server_payload,server_version FROM entity_cursors WHERE kind=4 AND identity=?",[&key.identity],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,i64>(2)?))).unwrap(),original);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=27",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn dead_space_pin_discard_and_page_marker_are_atomic_at_every_write() {
    let mut visited = 0;
    for failure in [
        Failure::SyncPage(0),
        Failure::SyncPage(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ]
    .into_iter()
    .chain((0..24).map(Failure::SyncPin))
    {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        space_scope(&mut store);
        dead(&mut store, &private, &proof);
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        let raw = owned("atomic", PinOwner::Space("dying-space".into()));
        store.failure = Some(failure);
        let result = finish(
            &mut store,
            &h,
            &private,
            &page(b"discard-atomic", false, &[arrival(1, &raw)]),
        );
        let exhausted = matches!(failure, Failure::SyncPin(_)) && result.is_ok();
        assert!(result.is_err() || exhausted, "{failure:?}");
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        if failure == Failure::Commit || exhausted {
            terminal(&store.db, &raw, 1);
            assert_eq!(
                store.sync_state(store.token()).unwrap().unwrap().marker,
                Some(b"discard-atomic".to_vec())
            );
        } else {
            assert_eq!(f.scan(), before, "{failure:?}")
        }
        if exhausted {
            assert!(visited >= 3);
            return;
        }
        if matches!(failure, Failure::SyncPin(_)) {
            visited += 1
        }
    }
    panic!("Pin orphan write enumeration did not terminate");
}
#[test]
fn dead_space_pin_evidence_and_terminal_mirrors_are_required_at_mount() {
    for change in [
        "DELETE FROM lifecycle_journals WHERE kind=27",
        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=27",
        "UPDATE lifecycle_journals SET expected_revision=0 WHERE kind=27",
        "UPDATE lifecycle_journals SET enrollment_epoch=enrollment_epoch+1 WHERE kind=27",
        "UPDATE entity_cursors SET owner_uuid=CAST('wrong-owner' AS BLOB) WHERE kind=4",
        "UPDATE entity_cursors SET deleted_at_ms=deleted_at_ms+1 WHERE kind=4",
        "UPDATE entity_cursors SET server_version=server_version+1 WHERE kind=4",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        space_scope(&mut store);
        dead(&mut store, &private, &proof);
        let raw = owned("proof", PinOwner::Space("dying-space".into()));
        land(&mut store, &private, &proof, b"proof", &[arrival(1, &raw)]);
        drop(store);
        let db = f.connection();
        db.execute_batch(change).unwrap();
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
        drop(db);
        let before = f.scan();
        assert!(
            matches!(
                Store::open(&mut control, &f.path),
                Err(Error::InvalidData | Error::RecoveryRequired)
            ),
            "{change}"
        );
        assert_eq!(f.scan(), before);
    }
}
#[test]
fn dead_space_pin_policy_history_survives_cleanup_without_active_authority() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    space_scope(&mut store);
    dead(&mut store, &private, &proof);
    let raw = owned("cleanup", PinOwner::Space("dying-space".into()));
    land(
        &mut store,
        &private,
        &proof,
        b"cleanup",
        &[arrival(1, &raw)],
    );
    let operation = OperationId::from_bytes([233; 16]);
    store
        .stage_sync_cleanup(
            store.token(),
            operation,
            OperationId::from_bytes([191; 16]),
            cleanup::Mode::Reconfigure,
        )
        .unwrap();
    cleanup_tests::quiesce(&mut store, operation);
    store.failure = Some(Failure::Commit);
    assert!(matches!(
        store.retire_local_sync_metadata(store.token(), operation),
        Err(Error::CommitOutcomeUnknown)
    ));
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=27",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert!(
        !store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4)",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
}
#[test]
fn dead_space_does_not_discard_an_unsigned_local_pin_with_the_same_lineage() {
    use phi_core::{
        bookmarks::creation::UrlInput,
        ids::Generation,
        pins::{Create, NewPin, Owner},
    };
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    space_scope(&mut store);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"space", true, &[arrival(1, &space())]),
    )
    .unwrap();
    let local: String = store
        .db
        .query_row(
            "SELECT local_ref_id FROM space_mappings WHERE global_uuid=CAST('dying-space' AS BLOB)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let request = Request {
        store: store.token().store,
        operation: OperationId::from_bytes([230; 16]),
        expected_revision: None,
        command: Command::CreatePins(Create {
            owner: Owner::Space {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                space: SpaceRef::Space(LocalSpaceId::new(local).unwrap()),
            },
            scope_generation: Generation::new(0).unwrap(),
            entries: vec![NewPin {
                panes: Vec::new(),
                title: "unsigned".into(),
                url: UrlInput::Serialized("https://pin.test/unsigned".into()),
                partner: None,
                layout: None,
            }],
            index: Some(0),
        }),
    };
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &request, date()).unwrap()
    else {
        panic!()
    };
    let lineage: Vec<u8> = store
        .db
        .query_row(
            "SELECT pin_lineage FROM tab_rows WHERE local_id=?",
            [ids[0].as_str()],
            |r| r.get(0),
        )
        .unwrap();
    let lineage = String::from_utf8(lineage).unwrap();
    hide(&mut store, &h, &private);
    let raw = owned(&lineage, PinOwner::Space("dying-space".into()));
    land(
        &mut store,
        &private,
        &proof,
        b"unsigned",
        &[arrival(1, &raw)],
    );
    assert!(
        store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                [ids[0].as_str()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=27) OR EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn a_purged_space_without_a_mapping_still_disposes_of_fresh_pin_arrivals() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    space_scope(&mut store);
    dead(&mut store, &private, &proof);
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"purge-owner", false, &[])).unwrap();
    assert_eq!(
        store
            .sweep_sync_space_retention(
                store.token(),
                &h,
                1001 + phi_core::sync::space_deletion::RETENTION_MS
            )
            .unwrap()
            .purged,
        1
    );
    assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM space_mappings WHERE global_uuid=CAST('dying-space' AS BLOB))", [], |r| r.get::<_,bool>(0)).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let raw = owned("after-purge", PinOwner::Space("dying-space".into()));
    land(
        &mut store,
        &private,
        &proof,
        b"after-purge",
        &[arrival(2, &raw)],
    );
    terminal(&store.db, &raw, 2);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
