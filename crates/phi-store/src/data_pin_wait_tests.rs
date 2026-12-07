use super::*;
use crate::values::PinSeedValue;
use phi_core::{bookmarks::editing::Patch, pin_identity::Seed, pins::SetPinSplit};

pub(in crate::data::tests) fn waiting(scope: i64, detached: bool) -> Fixture {
    let fixture = established(scope, false);
    mark_wait(&fixture, detached);
    fixture
}
fn mark_wait(fixture: &Fixture, detached: bool) {
    let db = fixture.connection();
    transfer::change_baseline(&db, "pin-a", |pin| {
        let mut partner = wire::SettingValue::string("missing", 950);
        partner.unknown = vec![0x78, 41];
        pin.split_partner_uuid = Some(partner);
    });
    db.execute("UPDATE tab_rows SET layout=NULL WHERE local_id='pin-a'", [])
        .unwrap();
    db.execute(
        "UPDATE entity_cursors SET pending_partner_lineage=CAST('missing' AS BLOB) WHERE kind=4",
        [],
    )
    .unwrap();
    if detached {
        let bytes: Vec<u8> = db
            .query_row(
                "SELECT reconciled_payload FROM entity_cursors WHERE kind=4",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let seed = Seed::new(bytes).unwrap().with_awaiting_partner().unwrap();
        db.execute(
            "UPDATE tab_rows SET pin_projection_seed=? WHERE local_id='pin-a'",
            [PinSeedValue(seed)],
        )
        .unwrap();
        db.execute("DELETE FROM entity_cursors WHERE kind=4", [])
            .unwrap();
        db.execute("DELETE FROM profile_mappings", []).unwrap();
        db.execute("DELETE FROM space_mappings", []).unwrap();
    }
}
fn unlink(scope: i64) -> Request {
    let mut request = edit(scope, 236, None, None);
    request.command = Command::SetPinSplit(SetPinSplit {
        panes: Vec::new(),
        id: LocalTabId::new("pin-a".into()).unwrap(),
        owner: owner(scope),
        scope_generation: Generation::new(4).unwrap(),
        partner: None,
        layout: Patch::Keep,
    });
    request
}
fn waits(db: &Connection, detached: bool) -> bool {
    if detached {
        db.query_row(
            "SELECT pin_projection_seed FROM tab_rows WHERE local_id='pin-a'",
            [],
            |r| r.get::<_, PinSeedValue>(0),
        )
        .unwrap()
        .0
        .awaiting_partner()
    } else {
        db.query_row(
            "SELECT pending_partner_lineage IS NOT NULL FROM entity_cursors WHERE kind=4",
            [],
            |r| r.get(0),
        )
        .unwrap()
    }
}

#[test]
fn pending_pin_partner_is_not_an_unlink_across_mount_content_edit_and_reopen() {
    for scope in 0..4 {
        for detached in [false, true] {
            let f = waiting(scope, detached);
            let before = transfer::assets(&f.connection(), "pin-a");
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(store.control.state().unwrap().high_water, 950);
            let request = edit(scope, 235, Some("edited"), None);
            store.execute_at(store.token(), &request, date()).unwrap();
            assert!(waits(&store.db, detached));
            assert!(intents(&store.db).get(Field::SplitPartner).is_none());
            drop(store);
            drop(control);
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let store = Store::open(&mut control, &f.path).unwrap();
            assert!(waits(&store.db, detached));
            assert_eq!(transfer::assets(&store.db, "pin-a"), before);
        }
    }
}

#[test]
fn explicit_unlink_of_a_physically_solo_waiting_pin_is_a_durable_edit() {
    for scope in 0..4 {
        for detached in [false, true] {
            let f = waiting(scope, detached);
            let request = unlink(scope);
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let before = transfer::assets(&store.db, "pin-a");
            store.failure = Some(Failure::Commit);
            assert_eq!(
                store.execute_at(store.token(), &request, date()),
                Err(Error::CommitOutcomeUnknown)
            );
            drop(store);
            drop(control);
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(
                store.execute_at(store.token(), &request, date()).unwrap(),
                Outcome::Changed(StoreRevision::new(1).unwrap())
            );
            assert!(!waits(&store.db, detached));
            let intent = intents(&store.db);
            let split = intent.get(Field::SplitPartner).unwrap();
            assert_eq!(split.str(), "");
            assert!(split.updated_at_ms > 950);
            assert_eq!(split.unknown, vec![0x78, 41]);
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT content_stamp FROM tab_rows WHERE local_id='pin-a'",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                900
            );
            assert_eq!(transfer::assets(&store.db, "pin-a"), before);
        }
    }
}

#[test]
fn unlink_wait_faults_roll_back_the_marker_intent_and_receipt_together() {
    for detached in [false, true] {
        for failure in [
            Failure::PinRow(0),
            Failure::PinIntent(0),
            Failure::Receipt,
            Failure::Sequence,
        ] {
            let f = waiting(1, detached);
            let request = unlink(1);
            let before = f.scan().digest();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            store.failure = Some(failure);
            assert!(store.execute_at(store.token(), &request, date()).is_err());
            assert!(waits(&store.db, detached));
            drop(store);
            drop(control);
            assert_eq!(f.scan().digest(), before);
        }
    }
}

#[test]
fn deletion_retires_a_wait_without_discarding_the_exact_server_baseline() {
    let f = waiting(1, false);
    let before = saved_cursors(&f.connection());
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let request = deletion(1, 237);
    store.execute_at(store.token(), &request, date()).unwrap();
    assert!(!waits(&store.db, false));
    let after = saved_cursors(&store.db);
    assert_eq!(before[0][2], after[0][2]); // Server ID.
    assert_eq!(before[0][4], after[0][4]); // Exact server payload.
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn space_cascade_releases_waits_with_claims_and_rollback_restores_both() {
    for scope in [2, 3] {
        let f = waiting(scope, false);
        let mut db = f.connection();
        let original = saved_cursors(&db);
        let before = f.scan().digest();
        let tx = db.transaction().unwrap();
        crate::data::sync::metadata::space_retention::reference_cascade(
            &tx,
            if scope == 2 { "work" } else { "default-space" },
        )
        .unwrap();
        assert!(tx.query_row("SELECT local_claim IS NULL AND pending_partner_lineage IS NULL FROM entity_cursors WHERE kind=4",[],|r|r.get::<_,bool>(0)).unwrap());
        let after = saved_cursors(&tx);
        assert_eq!(original[0][2], after[0][2]);
        assert_eq!(original[0][4], after[0][4]);
        crate::data::pins::validate(&tx, crate::data::header(&tx).unwrap().0 + 1).unwrap();
        tx.rollback().unwrap();
        assert_eq!(f.scan().digest(), before);
    }
}

#[test]
fn an_unbound_or_contradictory_wait_never_grants_mount_authority() {
    for fault in 0..5 {
        let f = waiting(1, false);
        let db = f.connection();
        match fault {
            0 => {
                db.execute("UPDATE entity_cursors SET pending_partner_lineage=CAST('wrong' AS BLOB) WHERE kind=4",[]).unwrap();
            }
            1 => {
                transfer::change_baseline(&db, "pin-a", |pin| {
                    pin.split_partner_uuid = Some(wire::SettingValue::string("legacy-ǅ", 950));
                });
                db.execute(
                    "UPDATE entity_cursors SET pending_partner_lineage=CAST('legacy-ǅ' AS BLOB) WHERE kind=4",
                    [],
                )
                .unwrap();
            }
            2 => {
                db.execute(
                    "UPDATE entity_cursors SET local_claim=NULL WHERE kind=4",
                    [],
                )
                .unwrap();
            }
            3 => {
                let mut intent = Intents::default();
                intent
                    .edit(Field::SplitPartner, "".into(), 1000, None)
                    .unwrap();
                db.execute(
                    "UPDATE tab_rows SET content_intent=? WHERE local_id='pin-a'",
                    [ContentIntentValue(intent)],
                )
                .unwrap();
            }
            _ => {
                db.execute("UPDATE entity_cursors SET pending_partner_lineage=CAST('MISSING' AS BLOB) WHERE kind=4",[]).unwrap();
            }
        }
        let before = f.scan().digest();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        assert!(Store::open(&mut control, &f.path).is_err());
        assert_eq!(f.scan().digest(), before);
    }
}

#[test]
fn cross_owner_copy_retains_the_wait_without_transferring_the_old_cursor() {
    for scope in [1, 2] {
        for mapped in [false, true] {
            let f = transfer::fixture_target(scope, false, mapped);
            mark_wait(&f, false);
            let original: Vec<u8> = f
                .connection()
                .query_row(
                    "SELECT reconciled_payload FROM entity_cursors WHERE kind=4",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let assets = transfer::assets(&f.connection(), "pin-a");
            let request = transfer::transfer(scope, 238);
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            store.failure = Some(Failure::Commit);
            assert_eq!(
                store.execute_at(store.token(), &request, date()),
                Err(Error::CommitOutcomeUnknown)
            );
            drop(store);
            drop(control);
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let ids = created(store.execute_at(store.token(), &request, date()).unwrap());
            assert_eq!(ids.len(), 1);
            let seed: PinSeedValue = store
                .db
                .query_row(
                    "SELECT pin_projection_seed FROM tab_rows WHERE local_id=?",
                    [ids[0].as_str()],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(seed.0.awaiting_partner());
            assert_eq!(seed.0.payload(), original);
            assert_eq!(transfer::assets(&store.db, ids[0].as_str()), assets);
            assert!(store.db.query_row("SELECT local_claim IS NULL AND pending_partner_lineage IS NULL AND pending_delete=1 FROM entity_cursors WHERE kind=4",[],|r|r.get::<_,bool>(0)).unwrap());
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT count(*) FROM entity_cursors WHERE kind=4",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                1
            );
        }
    }
}

#[test]
fn explicit_completion_of_a_wait_preserves_the_existing_logical_partner_stamp() {
    let f = waiting(1, false);
    let db = f.connection();
    transfer::change_baseline(&db, "pin-a", |pin| {
        pin.split_partner_uuid.as_mut().unwrap().value =
            Some(wire::Scalar::String("MISSING".into()));
    });
    transfer::neighbor(&db, "waiting-target", "missing", 1, "bV");
    let baseline: Vec<u8> = db
        .query_row(
            "SELECT reconciled_payload FROM entity_cursors WHERE kind=4",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let mut command = unlink(1);
    let Command::SetPinSplit(split) = &mut command.command else {
        panic!()
    };
    split.partner = Some(LocalTabId::new("waiting-target".into()).unwrap());
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store.execute_at(store.token(), &command, date()).unwrap();
    assert!(!waits(&store.db, false));
    assert!(
        store
            .db
            .query_row(
                "SELECT content_intent IS NULL FROM tab_rows WHERE local_id='pin-a'",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT reconciled_payload FROM entity_cursors WHERE kind=4",
                [],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        baseline
    );
    assert!(store.db.query_row("SELECT a.split_partner='waiting-target' AND b.split_partner='pin-a' FROM tab_rows a,tab_rows b WHERE a.local_id='pin-a' AND b.local_id='waiting-target'",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    Store::open(&mut control, &f.path).unwrap();
}
