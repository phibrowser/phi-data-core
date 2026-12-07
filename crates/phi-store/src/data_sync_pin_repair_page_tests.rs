//! Actual page repair isolation, marker durability and unchanged live projection.
use super::*;
use phi_core::{pin_identity::Key, sync::prepared::EntityKey};
#[path = "data_sync_pin_repair_application_tests.rs"]
mod application_tests;

fn identity(store: &Store<'_, '_>, row: &LocalTabId) -> Key {
    let bytes: Vec<u8> = store
        .db
        .query_row(
            "SELECT pin_lineage FROM tab_rows WHERE local_id=?",
            [row.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    Key::new(String::from_utf8(bytes).unwrap(), PinOwner::App).unwrap()
}

#[test]
fn pin_page_repairs_unsigned_collision_and_preserves_unrelated_publication_after_restart() {
    // Keeps the settle pass off: it witnesses the page's staging of a case (M4).
    crate::data::tests::keep_pin_repair_cases();
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(&mut store, &private, &proof, &[]);
    claim_tests::settle_empty(&mut store, &h, &private);
    let rows = claim_tests::create(&mut store, 2, false, 230);
    let key = identity(&store, &rows[0]);
    let peer = identity(&store, &rows[1]);
    let raw = pin(key.lineage(), "", "V", 300);
    let actual = arrival(1, &raw);
    drain(&mut store, &private, &proof, std::slice::from_ref(&actual));
    let cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
    assert_eq!(
        cases.len(),
        1,
        "the page must durably stage its conflicting component"
    );
    let case = cases[0].record.case();
    assert_eq!(cases[0].record.component().sources[0].row, rows[0]);
    assert_eq!(cases[0].record.component().pins[0].arrivals[0].key, key);
    assert!(
        store
            .db
            .query_row(
                "SELECT title='new pin 0' FROM tab_rows WHERE local_id=?",
                [rows[0].as_str()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof, &[actual]);
    assert_eq!(
        crate::pin_repairs::pending_in_view(&store.db)
            .unwrap()
            .len(),
        1
    );
    let request = Request {
        store: store.token().store,
        operation: OperationId::from_bytes([232; 16]),
        expected_revision: None,
        command: Command::EditPin(phi_core::pins::Edit {
            id: rows[0].clone(),
            owner: phi_core::pins::Owner::App,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            title: Some("blocked".into()),
            url: None,
        }),
    };
    assert!(
        matches!(store.execute_at(store.token(),&request,date()).unwrap(),Outcome::Rejected{reason:Rejection::PinIdentityRepairRequired(id),..} if id==case)
    );
    let (attempt, journal) = issue(&mut store, &h, &private, 210);
    assert_eq!(journal.artifact.record().entries.len(), 1);
    assert_eq!(
        journal.artifact.record().entries[0].snapshot.key,
        EntityKey {
            kind: Kind::Pin,
            identity: peer.encode()
        }
    );
    complete(&mut store, attempt, &journal, 1, 1).unwrap();
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        crate::pin_repairs::pending_in_view(&store.db).unwrap()[0]
            .record
            .case(),
        case
    );
}

#[test]
fn pin_page_repairs_share_one_revision_with_marker_and_recover_every_insert_boundary() {
    // Keeps the settle pass off: it witnesses the page's staging of a case (M4).
    crate::data::tests::keep_pin_repair_cases();
    for failure in [
        Some(Failure::SyncPage(0)),
        Some(Failure::SyncPage(1)),
        Some(Failure::SyncPinRepair(0)),
        Some(Failure::SyncPinRepair(1)),
        Some(Failure::Row),
        Some(Failure::Sequence),
        Some(Failure::Commit),
        None,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(&mut store, &private, &proof, &[]);
        claim_tests::settle_empty(&mut store, &h, &private);
        let rows = claim_tests::create(&mut store, 2, false, 230);
        let input: Vec<_> = rows
            .iter()
            .map(|row| arrival(1, &pin(identity(&store, row).lineage(), "", "V", 300)))
            .collect();
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        let (revision, sequence) = header(&store.db).unwrap();
        store.failure = failure;
        let result = finish(
            &mut store,
            &h,
            &private,
            &page(b"two-pin-repairs", false, &input),
        );
        assert_eq!(result.is_err(), failure.is_some(), "{failure:?}");
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        if failure.is_none() || failure == Some(Failure::Commit) {
            assert_eq!(header(&store.db).unwrap(), (revision + 1, sequence + 1));
            let pending = crate::pin_repairs::pending_in_view(&store.db).unwrap();
            assert_eq!(pending.len(), 2);
            for case in pending {
                assert_eq!(case.record.view().get(), revision);
                assert_eq!(case.created_sequence.get(), sequence + 1);
            }
            assert_eq!(
                store
                    .sync_state(store.token())
                    .unwrap()
                    .unwrap()
                    .marker
                    .as_deref(),
                Some(b"two-pin-repairs".as_slice())
            );
        } else {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
    }
}

#[test]
fn pin_page_repairs_hold_both_split_sources_and_allow_a_separate_pin() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(&mut store, &private, &proof, &[]);
    claim_tests::settle_empty(&mut store, &h, &private);
    let rows = claim_tests::create(&mut store, 2, true, 230);
    let peer = claim_tests::create(&mut store, 1, false, 233).remove(0);
    let a = identity(&store, &rows[0]);
    let b = identity(&store, &rows[1]);
    let other = identity(&store, &peer);
    let images = crate::pin_evidence::capture_in_view(
        &store.db,
        store.token().store,
        StoreRevision::new(header(&store.db).unwrap().0).unwrap(),
        &rows,
    )
    .unwrap();
    let input = arrival(1, &pin(a.lineage(), b.lineage(), "V", 300));
    let h = drain(&mut store, &private, &proof, &[input]);
    let cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
    assert_eq!(cases.len(), 1);
    assert_eq!(cases[0].record.component().sources.len(), 2);
    assert_eq!(cases[0].record.component().pins.len(), 2);
    for image in &images {
        assert_eq!(
            cases[0]
                .record
                .component()
                .sources
                .iter()
                .find(|s| s.row == image.row)
                .unwrap()
                .original,
            image.original
        );
    }
    let (attempt, j) = issue(&mut store, &h, &private, 210);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.key.identity,
        other.encode()
    );
    complete(&mut store, attempt, &j, 1, 1).unwrap();
    let after = crate::pin_evidence::capture_in_view(
        &store.db,
        store.token().store,
        StoreRevision::new(header(&store.db).unwrap().0).unwrap(),
        &rows,
    )
    .unwrap();
    assert_eq!(images, after);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pin_page_repairs_do_not_stage_half_of_an_unrepresented_incoming_split() {
    // Keeps the settle pass off: it witnesses the page's staging of a case (M4).
    crate::data::tests::keep_pin_repair_cases();
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(&mut store, &private, &proof, &[]);
    claim_tests::settle_empty(&mut store, &h, &private);
    let row = claim_tests::create(&mut store, 1, false, 230).remove(0);
    let key = identity(&store, &row);
    let tag = EntityKey {
        kind: Kind::Pin,
        identity: key.encode(),
    }
    .tag()
    .unwrap();
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &pin(key.lineage(), "missing-peer", "V", 300))],
    );
    assert!(
        crate::pin_repairs::pending_in_view(&store.db)
            .unwrap()
            .is_empty()
    );
    assert!(store.db.query_row("SELECT disposition=0 FROM unreadable_arrivals WHERE tag_hash=? AND server_version=1",[&tag],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(2, &pin(key.lineage(), "", "V", 400))],
    );
    let cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
    assert_eq!(cases.len(), 1);
    assert_eq!(
        cases[0].record.component().pins[0].arrivals[0]
            .version
            .get(),
        2
    );
    assert!(
        store
            .db
            .query_row(
                "SELECT title='new pin 0' AND split_partner IS NULL FROM tab_rows WHERE local_id=?",
                [row.as_str()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
